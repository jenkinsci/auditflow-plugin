package io.jenkins.plugins.auditlogger;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import jenkins.model.Jenkins;

/**
 * Production-grade audit log storage.
 *
 * Design for heavy load:
 * - Lock-free ConcurrentLinkedQueue for incoming events (zero blocking on callers)
 * - Single daemon writer thread drains queue and writes batches
 * - Persistent BufferedWriter (no open/close per entry)
 * - Bounded in-memory ring buffer (ArrayDeque + ReadWriteLock) for UI/API queries
 * - Automatic file rotation on size threshold
 * - Proper shutdown with flush guarantee
 * - Data masking integrated before persistence
 */
public class AuditLogStorage {
    private static final Logger LOGGER = Logger.getLogger(AuditLogStorage.class.getName());
    private static final String AUDIT_LOGS_DIR = "auditflow-logs";
    private static final String LOG_FILE_NAME = "audit.jsonl";
    private static final String LEGACY_LOG_FILE_NAME = "audit.log";
    private static final String ROTATED_LOG_PREFIX = "audit_";
    private static final String LOG_FILE_EXTENSION = ".jsonl";
    private static final int MAX_ENTRIES_IN_MEMORY = 10_000;
    private static final int MAX_QUERY_ENTRIES_IN_MEMORY = 250_000;
    private static final int DEFAULT_BATCH_SIZE = 100;
    private static final long DEFAULT_FLUSH_INTERVAL_MS = 5_000;
    private static final long PRUNE_CHECK_INTERVAL_MS = 60_000L;
    /** Minimum pause between rotation attempts after one has failed (see {@link #rotateLogFile}). */
    private static final long ROTATION_RETRY_BACKOFF_MS = 60_000L;
    private static final int NEWLINE_BYTES = System.lineSeparator().getBytes(StandardCharsets.UTF_8).length;
    private static final DateTimeFormatter ROTATED_LOG_DATE_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd");
        private static final DateTimeFormatter LEGACY_ROTATED_LOG_DATE_FORMAT = DateTimeFormatter.BASIC_ISO_DATE;
    private static final Pattern ROTATED_LOG_PATTERN =
            Pattern.compile("^audit_(\\d{4}-\\d{2}-\\d{2})(?:_(\\d+))?\\.jsonl$");
        private static final Pattern LEGACY_ROTATED_LOG_PATTERN =
            Pattern.compile("^audit\\.(\\d{8})-(\\d{6})\\.jsonl$");

    // Singleton — one instance shared across all callers
    private static volatile AuditLogStorage instance;

    // Anomaly detection — wired into every event
    // not final so tests can inject a mock detector via reflection
    private AnomalyDetector anomalyDetector = new AnomalyDetector();

    // Bounded in-memory buffer for queries (UI, API, export)
    private final ArrayDeque<AuditLogEntry> memoryBuffer = new ArrayDeque<>(MAX_ENTRIES_IN_MEMORY + 64);
    private final ReentrantReadWriteLock bufferLock = new ReentrantReadWriteLock();

    // Lock-free write queue — callers never block
    private final ConcurrentLinkedQueue<AuditLogEntry> writeQueue = new ConcurrentLinkedQueue<>();
    private final AtomicInteger writeQueueSize = new AtomicInteger(0);
    private final AtomicBoolean urgentDrainScheduled = new AtomicBoolean(false);

    // Persistent writer — opened once, flushed in batches
    private volatile BufferedWriter currentWriter;
    private volatile File currentLogFile;
    private volatile LocalDate currentLogDate;
    private volatile long currentLogSizeBytes;
    private final Object writerLock = new Object();
    private final Object schedulerLock = new Object();
    /** Epoch millis before which a failed rotation is not retried. Guarded by {@link #writerLock}. */
    private long rotationRetryNotBeforeMs;
    /** Epoch millis of the last automatic retention prune check. Guarded by {@link #writerLock}. */
    private long lastPruneCheckMs;

    // Async writer thread
    private final ScheduledExecutorService writerScheduler;
    private volatile ScheduledFuture<?> periodicFlushTask;
    private volatile long scheduledFlushIntervalMs;
    private volatile boolean shuttingDown = false;

    private final Gson gson = new GsonBuilder()
            .registerTypeAdapter(AuditLogEntry.class, new AuditLogEntrySerializer())
            .disableHtmlEscaping()
            .create();

    private AuditLogStorage() {
        writerScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "Audit-Log-Writer");
            t.setDaemon(true);
            return t;
        });
    }

    public static AuditLogStorage getInstance() {
        AuditLogStorage local = instance;
        if (local == null) {
            synchronized (AuditLogStorage.class) {
                local = instance;
                if (local == null) {
                    instance = local = new AuditLogStorage();
                }
            }
        }
        return local;
    }

    /**
     * Initialize storage: ensure dirs, load recent logs, start writer thread.
     * Called once during plugin startup.
     */
    public void initialize() {
        ensureAuditLogsDirectoryExists();
        AuditLoggerConfiguration config = getConfigurationSafely();
        if (config != null) {
            pruneExpiredLogFiles(config);
        }
        loadRecentLogs();

        long flushMs = config != null ? Math.max(1000L, config.getBatchFlushIntervalSeconds() * 1000L) : DEFAULT_FLUSH_INTERVAL_MS;
        synchronized (schedulerLock) {
            if (!shuttingDown && !writerScheduler.isShutdown() && periodicFlushTask == null) {
                scheduledFlushIntervalMs = flushMs;
                periodicFlushTask = writerScheduler.scheduleWithFixedDelay(
                        this::drainWriteQueueSafely, flushMs, flushMs, TimeUnit.MILLISECONDS);
            }
        }
        LOGGER.info("Audit log storage initialized (dir=" + getAuditLogsDir().getAbsolutePath() + ")");
    }

    /**
     * Apply persisted global configuration once Jenkins reaches {@code SYSTEM_CONFIG_LOADED}.
     * Avoids pruning archives using the 90-day fallback while {@code AuditLoggerConfiguration} is unavailable.
     */
    void onConfigurationLoaded(AuditLoggerConfiguration config) {
        if (config == null || shuttingDown) {
            return;
        }
        synchronized (writerLock) {
            pruneExpiredLogFiles(config);
            lastPruneCheckMs = System.currentTimeMillis();
        }
        long desiredFlushMs = Math.max(1000L, config.getBatchFlushIntervalSeconds() * 1000L);
        synchronized (schedulerLock) {
            if (!shuttingDown && !writerScheduler.isShutdown() && desiredFlushMs != scheduledFlushIntervalMs) {
                if (periodicFlushTask != null) {
                    periodicFlushTask.cancel(false);
                }
                scheduledFlushIntervalMs = desiredFlushMs;
                periodicFlushTask = writerScheduler.scheduleWithFixedDelay(
                        this::drainWriteQueueSafely, desiredFlushMs, desiredFlushMs, TimeUnit.MILLISECONDS);
            }
        }
    }

    /**
     * Record an audit event. Non-blocking — entry is queued for async disk write.
     * Returns immediately; typical latency &lt; 1 microsecond.
     */
    public void addEntry(AuditLogEntry entry) {
        if (entry == null || shuttingDown) return;

        AuditLoggerConfiguration config = getConfigurationSafely();

        // Apply data masking before storing
        try {
            if (config == null || config.isMaskTokens() || config.isMaskCreditCards() || config.isMaskEmailAddresses()) {
                DataMasker.maskEntry(entry, config);
            }
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Data masking failed, storing unmasked", e);
        }

        // Add to in-memory buffer (bounded)
        bufferLock.writeLock().lock();
        try {
            memoryBuffer.addLast(entry);
            while (memoryBuffer.size() > MAX_ENTRIES_IN_MEMORY) {
                memoryBuffer.removeFirst();
            }
        } finally {
            bufferLock.writeLock().unlock();
        }

        // Run anomaly detection after masking and buffering so alert text matches stored data.
        try {
            anomalyDetector.analyze(entry, config);
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Anomaly detection failed for entry", e);
        }

        // Direct webhook notification for high-priority / critical audit events (Issue #44)
        try {
            if (config != null && config.isEnableWebhookAlerts()) {
                WebhookDispatcher.getInstance().dispatchAuditLog(entry, config);
            }
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Direct audit log webhook dispatch failed for entry", e);
        }

        // Optional non-blocking email notification for critical direct audit events
        try {
            if (config != null && config.isEnableEmailAlerts() && config.isEnableCriticalEmailAlerts()) {
                EmailDispatcher.getInstance().dispatchAuditLog(entry, config);
            }
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Direct critical audit log email dispatch failed for entry", e);
        }

        // Queue for async disk write (lock-free)
        writeQueue.offer(entry);
        int queueLen = writeQueueSize.incrementAndGet();

        // Coalesce high-watermark urgent drain triggers to avoid task floods under event bursts
        if (queueLen > getBatchSize() * 2 && !writerScheduler.isShutdown()
                && urgentDrainScheduled.compareAndSet(false, true)) {
            try {
                writerScheduler.execute(this::drainWriteQueueSafely);
            } catch (RejectedExecutionException ignored) {
                urgentDrainScheduled.set(false);
            }
        }
    }

    /**
     * Get all entries on disk (up to the query safety ceiling).
     * Returns a defensive copy.
     */
    public List<AuditLogEntry> getAllEntries() {
        return filterEntries(null, null, null, null);
    }

    /** Fast existence check used by the UI to avoid loading every entry during page render. */
    public boolean hasEntries() {
        drainWriteQueue();
        bufferLock.readLock().lock();
        try {
            if (!memoryBuffer.isEmpty()) {
                return true;
            }
        } finally {
            bufferLock.readLock().unlock();
        }

        synchronized (writerLock) {
            for (File file : listAuditLogFiles()) {
                if (file.exists() && file.length() > 0L) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Get the anomaly detector instance for querying alerts. */
    public AnomalyDetector getAnomalyDetector() {
        return anomalyDetector;
    }

    /**
     * Force pending audit entries to be written immediately.
     * Useful for events such as immediate restarts where the JVM may terminate
     * before the scheduled writer thread gets its next flush window.
     */
    public void flushNow() {
        if (shuttingDown) {
            return;
        }
        drainWriteQueue();
    }

    /**
     * Filter entries by criteria. Returns a defensive copy.
     */
    public List<AuditLogEntry> filterEntries(String username, String action, Long startTime, Long endTime) {
        drainWriteQueue();
        File logsDir = getAuditLogsDir();
        List<File> filesToRead;
        synchronized (writerLock) {
            AuditLoggerConfiguration config = getConfigurationSafely();
            if (config != null) {
                pruneExpiredLogFilesPeriodically(config);
            }
            filesToRead = listAuditLogFiles(logsDir);
        }
        return loadEntriesFromFiles(logsDir, filesToRead, username, action, startTime, endTime);
    }

    /**
     * Periodic entry point for the writer thread. A {@link ScheduledExecutorService} silently cancels
     * every later run of a periodic task once one run throws, which would stop all writes (and with them
     * size/day rotation) until Jenkins restarts, so nothing may escape from here.
     */
    private void drainWriteQueueSafely() {
        try {
            drainWriteQueue();
        } catch (Throwable t) {
            LOGGER.log(Level.SEVERE, "Audit log writer run failed; it will be retried on the next flush", t);
        }
    }

    /**
     * Drain write queue and flush entries to disk in a batch.
     * Called periodically by the scheduler and on-demand when queue is large.
     */
    private void drainWriteQueue() {
        // Safety net: write expired pending auth entries that were never enriched.
        // This prevents data loss when the user's next request doesn't reach AuditRequestCapture.
        List<AuditLogEntry> expired = RequestHolder.drainExpiredEntries();
        for (AuditLogEntry e : expired) {
            addEntry(e);
        }

        synchronized (writerLock) {
            urgentDrainScheduled.set(false);
            List<AuditLogEntry> batch = new ArrayList<>();
            AuditLogEntry entry;
            int maxDrain = getBatchSize() * 4; // prevent starvation if queue fills faster
            int drained = 0;
            while ((entry = writeQueue.poll()) != null && drained < maxDrain) {
                batch.add(entry);
                drained++;
            }
            writeQueueSize.addAndGet(-drained);
            if (batch.isEmpty()) return;

            try {
                // Detect external file truncation/deletion and reopen writer
                if (currentWriter != null && currentLogFile != null) {
                    if (!currentLogFile.exists() || currentLogFile.length() == 0) {
                        closeWriter();
                        currentLogDate = null;
                        currentLogSizeBytes = 0L;
                    } else {
                        currentLogSizeBytes = currentLogFile.length();
                        if (currentLogDate == null) {
                            currentLogDate = resolveLogFileDate(currentLogFile);
                        }
                    }
                }

                AuditLoggerConfiguration config = getConfigurationSafely();
                long maxSize = config != null ? config.getMaxLogFileSizeBytes() : 50L * 1024 * 1024;
                boolean rotationEnabled = config == null || config.isEnableLogRotation();
                if (config != null) {
                    pruneExpiredLogFilesPeriodically(config);
                }

                for (AuditLogEntry e : batch) {
                    LocalDate entryDate = toLogDate(e.getTimestamp());
                    ensureWriterOpen(entryDate);

                    if (rotationEnabled) {
                        rotateForNewDay(entryDate);
                    }

                    String json = gson.toJson(e);
                    currentWriter.write(json);
                    currentWriter.newLine();

                    currentLogSizeBytes += estimateSerializedSize(json);

                    if (rotationEnabled && currentLogSizeBytes > maxSize && !rotationBackedOff()) {
                        currentWriter.flush();
                        closeWriter();
                        rotateLogFile(currentLogFile, currentLogDate != null ? currentLogDate : entryDate);
                        ensureWriterOpen(entryDate);
                    }
                }

                currentWriter.flush();
                if (currentLogFile != null && currentLogFile.exists()) {
                    currentLogSizeBytes = currentLogFile.length();
                }
            } catch (IOException ex) {
                LOGGER.log(Level.SEVERE, "Failed to write " + batch.size() + " audit entries", ex);
                closeWriter();
                currentLogDate = null;
                currentLogSizeBytes = 0L;
                // Re-queue entries for retry (up to a limit to prevent infinite loop)
                if (writeQueueSize.get() < MAX_ENTRIES_IN_MEMORY) {
                    batch.forEach(e -> {
                        writeQueue.offer(e);
                        writeQueueSize.incrementAndGet();
                    });
                } else {
                    LOGGER.severe("AUDIT DATA LOSS: Write queue full (" + writeQueueSize.get()
                            + " entries). " + batch.size() + " entries DROPPED. "
                            + "Check disk space and I/O health immediately.");
                }
            }
        }
    }

    private void ensureWriterOpen(LocalDate preferredLogDate) throws IOException {
        if (currentWriter == null) {
            ensureAuditLogsDirectoryExists();
            currentLogFile = getCurrentLogFile();
            if (currentLogFile.exists() && currentLogFile.length() > 0) {
                currentLogSizeBytes = currentLogFile.length();
                currentLogDate = resolveLogFileDate(currentLogFile);
            } else {
                currentLogSizeBytes = currentLogFile.exists() ? currentLogFile.length() : 0L;
                currentLogDate = preferredLogDate != null ? preferredLogDate : currentUtcDate();
            }
            FileOutputStream fos = new FileOutputStream(currentLogFile, true);
            try {
                currentWriter = new BufferedWriter(
                        new OutputStreamWriter(fos, StandardCharsets.UTF_8),
                        32 * 1024); // 32KB write buffer
            } catch (RuntimeException e) {
                try {
                    fos.close();
                } catch (IOException closeError) {
                    e.addSuppressed(closeError);
                }
                throw e;
            }
        }
    }

    private void closeWriter() {
        BufferedWriter writer = currentWriter;
        currentWriter = null;
        if (writer != null) {
            try (writer) {
                writer.flush();
            } catch (IOException ignored) {
            }
        }
    }

    private void rotateForNewDay(LocalDate entryDate) throws IOException {
        if (currentLogFile == null || currentLogDate == null) {
            return;
        }
        if (!entryDate.isAfter(currentLogDate) || rotationBackedOff()) {
            return;
        }
        if (currentLogFile.exists() && currentLogSizeBytes > 0L) {
            closeWriter();
            rotateLogFile(currentLogFile, currentLogDate);
        } else {
            currentLogDate = entryDate;
        }
        ensureWriterOpen(entryDate);
    }

    private boolean rotationBackedOff() {
        return System.currentTimeMillis() < rotationRetryNotBeforeMs;
    }

    /**
     * Moves the active log to its archive name. If the move fails (for example because the directory or file
     * is not writable), the active file simply keeps growing, so the failure is logged as a warning and
     * rotation is retried after {@link #ROTATION_RETRY_BACKOFF_MS}. Without the pause, every entry written
     * afterwards would close and reopen the file, retry the move and log another stack trace.
     */
    private void rotateLogFile(File logFile, LocalDate logDate) {
        if (logFile == null || !logFile.exists() || logFile.length() == 0L) {
            currentLogDate = null;
            currentLogSizeBytes = 0L;
            return;
        }
        try {
            File rotated = nextRotatedLogFile(logFile.getParentFile(), logDate != null ? logDate : currentUtcDate());
            try {
                Files.move(logFile.toPath(), rotated.toPath(), StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(logFile.toPath(), rotated.toPath());
            }
            LOGGER.info("Rotated audit log to: " + rotated.getName());
            currentLogDate = null;
            currentLogSizeBytes = 0L;
            rotationRetryNotBeforeMs = 0L;
        } catch (IOException e) {
            rotationRetryNotBeforeMs = System.currentTimeMillis() + ROTATION_RETRY_BACKOFF_MS;
            LOGGER.log(Level.WARNING, "Failed to rotate audit log " + logFile.getAbsolutePath() + " ("
                    + logFile.length() + " bytes); it will keep growing and rotation is retried in "
                    + (ROTATION_RETRY_BACKOFF_MS / 1000) + "s", e);
        }
    }

    private File nextRotatedLogFile(File directory, LocalDate logDate) {
        String baseName = ROTATED_LOG_PREFIX + ROTATED_LOG_DATE_FORMAT.format(logDate);
        File candidate = new File(directory, baseName + LOG_FILE_EXTENSION);
        int suffix = 1;
        while (candidate.exists()) {
            candidate = new File(directory, baseName + "_" + suffix + LOG_FILE_EXTENSION);
            suffix++;
        }
        return candidate;
    }

    /**
     * Flush all pending writes and shut down the writer thread.
     * Called on plugin stop.
     */
    public void shutdown() {
        shuttingDown = true;
        drainWriteQueue(); // flush remaining
        writerScheduler.shutdown();
        try {
            if (!writerScheduler.awaitTermination(10, TimeUnit.SECONDS)) {
                LOGGER.warning("Audit writer did not terminate in 10s, forcing shutdown");
                writerScheduler.shutdownNow();
                writerScheduler.awaitTermination(2, TimeUnit.SECONDS);
            }
        } catch (InterruptedException e) {
            writerScheduler.shutdownNow();
            Thread.currentThread().interrupt();
        }
        // Final drain after scheduler stopped — picks up anything queued during shutdown
        drainWriteQueue();
        synchronized (writerLock) {
            closeWriter();
            currentLogDate = null;
            currentLogSizeBytes = 0L;
        }
        clearInstance();
        LOGGER.info("Audit log storage shut down. No pending writes.");
    }

    
    static void clearInstance() {
        instance = null;
    }


    // --- File helpers ---

    private File getAuditLogsDir() {
        Jenkins jenkins = Jenkins.getInstanceOrNull();
        if (jenkins == null) return new File(AUDIT_LOGS_DIR);
        return new File(jenkins.getRootDir(), AUDIT_LOGS_DIR);
    }

    private void ensureAuditLogsDirectoryExists() {
        File dir = getAuditLogsDir();
        if (!dir.exists() && dir.mkdirs()) {
            LOGGER.info("Created audit logs directory: " + dir.getAbsolutePath());
        }
    }

    private File getCurrentLogFile() {
        return new File(getAuditLogsDir(), LOG_FILE_NAME);
    }

    private AuditLoggerConfiguration getConfigurationSafely() {
        try {
            return AuditLoggerConfiguration.get();
        } catch (Exception ignored) {
            return null;
        }
    }

    private LocalDate currentUtcDate() {
        return LocalDate.now(ZoneOffset.UTC);
    }

    private LocalDate toLogDate(long timestampMs) {
        return Instant.ofEpochMilli(timestampMs).atZone(ZoneOffset.UTC).toLocalDate();
    }

    private long estimateSerializedSize(String json) {
        return json.getBytes(StandardCharsets.UTF_8).length + NEWLINE_BYTES;
    }

    public void pruneExpiredLogFiles(int retentionDays) {
        synchronized (writerLock) {
            pruneExpiredLogFiles(getAuditLogsDir(), retentionDays);
        }
    }

    private void pruneExpiredLogFiles(AuditLoggerConfiguration config) {
        if (config == null) {
            return;
        }
        int retentionDays = config.getLogRetentionDays();
        pruneExpiredLogFiles(getAuditLogsDir(), retentionDays);
    }

    private void pruneExpiredLogFilesPeriodically(AuditLoggerConfiguration config) {
        if (config == null) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now - lastPruneCheckMs < PRUNE_CHECK_INTERVAL_MS) {
            return;
        }
        lastPruneCheckMs = now;
        pruneExpiredLogFiles(config);
    }

    private void pruneExpiredLogFiles(File logDirectory, int retentionDays) {
        if (retentionDays <= 0) {
            return;
        }

        File[] files = logDirectory.listFiles();
        if (files == null || files.length == 0) {
            return;
        }

        LocalDate cutoffDate = currentUtcDate().minusDays(retentionDays);
        for (File file : files) {
            if (!isManagedLogFile(file)) {
                continue;
            }
            if (LOG_FILE_NAME.equals(file.getName())) {
                continue;
            }
            if (currentLogFile != null && currentLogFile.equals(file) && currentWriter != null) {
                continue;
            }

            LocalDate fileDate = resolveLogFileDate(file);
            if (fileDate != null && fileDate.isBefore(cutoffDate) && file.delete()) {
                LOGGER.info("Deleted expired audit log: " + file.getName());
            }
        }
    }

    private boolean isManagedLogFile(File file) {
        if (file == null || !file.isFile()) {
            return false;
        }
        String name = file.getName();
        return LOG_FILE_NAME.equals(name)
                || LEGACY_LOG_FILE_NAME.equals(name)
                || ROTATED_LOG_PATTERN.matcher(name).matches()
                || LEGACY_ROTATED_LOG_PATTERN.matcher(name).matches();
    }

    private LocalDate resolveLogFileDate(File file) {
        if (file == null || !file.exists()) {
            return null;
        }

        String name = file.getName();
        if (LOG_FILE_NAME.equals(name)) {
            if (currentLogDate != null) {
                return currentLogDate;
            }
            return Instant.ofEpochMilli(file.lastModified()).atZone(ZoneOffset.UTC).toLocalDate();
        }
        if (LEGACY_LOG_FILE_NAME.equals(name)) {
            return Instant.ofEpochMilli(file.lastModified()).atZone(ZoneOffset.UTC).toLocalDate();
        }

        Matcher matcher = ROTATED_LOG_PATTERN.matcher(name);
        if (matcher.matches()) {
            try {
                return LocalDate.parse(matcher.group(1), ROTATED_LOG_DATE_FORMAT);
            } catch (Exception e) {
                LOGGER.log(Level.FINE, "Failed to parse rotated audit log date from " + name, e);
                return null;
            }
        }

        Matcher legacyMatcher = LEGACY_ROTATED_LOG_PATTERN.matcher(name);
        if (legacyMatcher.matches()) {
            try {
                return LocalDate.parse(legacyMatcher.group(1), LEGACY_ROTATED_LOG_DATE_FORMAT);
            } catch (Exception e) {
                LOGGER.log(Level.FINE, "Failed to parse legacy rotated audit log date from " + name, e);
            }
        }
        return null;
    }

    private int resolveRotatedLogSegment(File file) {
        if (file == null) {
            return Integer.MAX_VALUE;
        }

        String name = file.getName();
        if (LOG_FILE_NAME.equals(name)) {
            return Integer.MAX_VALUE;
        }
        if (LEGACY_LOG_FILE_NAME.equals(name)) {
            return -1;
        }

        Matcher matcher = ROTATED_LOG_PATTERN.matcher(name);
        if (matcher.matches()) {
            return parseSegmentNumber(matcher.group(2), 0);
        }

        Matcher legacyMatcher = LEGACY_ROTATED_LOG_PATTERN.matcher(name);
        if (legacyMatcher.matches()) {
            return parseSegmentNumber(legacyMatcher.group(2), Integer.MAX_VALUE - 1);
        }

        return Integer.MAX_VALUE - 1;
    }

    private static int parseSegmentNumber(String rawSegment, int defaultValue) {
        if (rawSegment == null || rawSegment.isEmpty()) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(rawSegment);
        } catch (NumberFormatException e) {
            return Integer.MAX_VALUE - 2;
        }
    }

    private List<File> listAuditLogFiles() {
        return listAuditLogFiles(getAuditLogsDir());
    }

    private List<File> listAuditLogFiles(File logDirectory) {
        File[] files = logDirectory.listFiles(this::isManagedLogFile);
        if (files == null || files.length == 0) {
            return Collections.emptyList();
        }

        List<File> logFiles = new ArrayList<>(Arrays.asList(files));
        logFiles.sort(Comparator
                .comparing((File file) -> {
                    LocalDate date = resolveLogFileDate(file);
                    return date != null ? date : LocalDate.MAX;
                })
                .thenComparingInt(this::resolveRotatedLogSegment)
                .thenComparing(File::getName));
        return logFiles;
    }

    private List<AuditLogEntry> loadEntriesFromDisk(File logDirectory,
                                                    String username, String action, Long startTime, Long endTime) {
        return loadEntriesFromFiles(logDirectory, listAuditLogFiles(logDirectory), username, action, startTime, endTime);
    }

    private List<AuditLogEntry> loadEntriesFromFiles(File logDirectory,
                                                     List<File> files,
                                                     String username,
                                                     String action,
                                                     Long startTime,
                                                     Long endTime) {
        ArrayDeque<AuditLogEntry> bounded = new ArrayDeque<>();
        Set<File> attempted = new HashSet<>();
        boolean truncated = false;
        boolean activeRotatedMidRead = false;

        for (File file : files) {
            attempted.add(file);
            if (!shouldReadFileForRange(file, startTime, endTime)) {
                continue;
            }
            FileReadStatus status = loadEntriesFromFile(
                    file, bounded, MAX_QUERY_ENTRIES_IN_MEMORY, username, action, startTime, endTime);
            if (status.truncated) {
                truncated = true;
            }
            if (status.missing && LOG_FILE_NAME.equals(file.getName())) {
                activeRotatedMidRead = true;
            }
        }

        // If active audit.jsonl rotated while earlier archives were being scanned, read newly created segments
        if (activeRotatedMidRead && logDirectory != null) {
            for (File file : listAuditLogFiles(logDirectory)) {
                if (attempted.contains(file) || !shouldReadFileForRange(file, startTime, endTime)) {
                    continue;
                }
                FileReadStatus status = loadEntriesFromFile(
                        file, bounded, MAX_QUERY_ENTRIES_IN_MEMORY, username, action, startTime, endTime);
                if (status.truncated) {
                    truncated = true;
                }
            }
        }

        if (truncated) {
            LOGGER.log(Level.WARNING,
                    "Audit log query exceeded {0} matching entries; returning the most recent entries to avoid heap exhaustion",
                    MAX_QUERY_ENTRIES_IN_MEMORY);
        }

        List<AuditLogEntry> entries = new ArrayList<>(bounded);
        entries.sort(Comparator.comparingLong(AuditLogEntry::getTimestamp));
        return entries;
    }

    private boolean shouldReadFileForRange(File file, Long startTime, Long endTime) {
        if (file == null || (startTime == null && endTime == null)) {
            return true;
        }
        String name = file.getName();
        if (LOG_FILE_NAME.equals(name) || LEGACY_LOG_FILE_NAME.equals(name)) {
            return true;
        }
        if (!ROTATED_LOG_PATTERN.matcher(name).matches()
                && !LEGACY_ROTATED_LOG_PATTERN.matcher(name).matches()) {
            return true;
        }
        LocalDate fileDate = resolveLogFileDate(file);
        if (fileDate == null) {
            return true;
        }
        if (startTime != null) {
            LocalDate minDate = toLogDate(startTime).minusDays(1L);
            if (fileDate.isBefore(minDate)) {
                return false;
            }
        }
        if (endTime != null) {
            LocalDate maxDate = toLogDate(endTime).plusDays(1L);
            if (fileDate.isAfter(maxDate)) {
                return false;
            }
        }
        return true;
    }

    private FileReadStatus loadEntriesFromFile(File file,
                                             ArrayDeque<AuditLogEntry> entries,
                                             int maxEntries,
                                             String username,
                                             String action,
                                             Long startTime,
                                             Long endTime) {
        FileReadStatus status = new FileReadStatus();
        boolean legacy = LEGACY_LOG_FILE_NAME.equals(file.getName());
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                AuditLogEntry entry = legacy ? parseLegacyLine(trimmed) : parseJsonLine(trimmed);
                if (entry != null && matchesFilters(entry, username, action, startTime, endTime)) {
                    while (maxEntries > 0 && entries.size() >= maxEntries) {
                        entries.removeFirst();
                        status.truncated = true;
                    }
                    entries.addLast(entry);
                }
            }
        } catch (FileNotFoundException | NoSuchFileException e) {
            status.missing = true;
            LOGGER.log(Level.FINE, "Audit log file moved or missing during read: " + file.getName(), e);
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, "Failed to load audit logs from " + file.getName(), e);
        }
        return status;
    }

    private static final class FileReadStatus {
        boolean truncated;
        boolean missing;
    }

    private boolean matchesFilters(AuditLogEntry entry, String username, String action, Long startTime, Long endTime) {
        if (entry == null) {
            return false;
        }
        if (username != null && !username.isEmpty() && !entry.getUsername().equalsIgnoreCase(username)) {
            return false;
        }
        if (action != null && !action.isEmpty() && !matchesActionFilter(entry.getAction(), action)) {
            return false;
        }
        if (startTime != null && entry.getTimestamp() < startTime) {
            return false;
        }
        return endTime == null || entry.getTimestamp() <= endTime;
    }

    static boolean matchesActionFilter(String entryAction, String requestedAction) {
        if (entryAction == null || requestedAction == null) {
            return false;
        }
        if (entryAction.equalsIgnoreCase(requestedAction)) {
            return true;
        }
        String cleanEntry = entryAction.startsWith("[CLI] ") ? entryAction.substring(6).trim() : entryAction;
        String cleanReq = requestedAction.startsWith("[CLI] ") ? requestedAction.substring(6).trim() : requestedAction;
        if (cleanEntry.equalsIgnoreCase(cleanReq)) {
            return true;
        }
        if (cleanEntry.replace(' ', '_').equalsIgnoreCase(cleanReq.replace(' ', '_'))) {
            return true;
        }
        if ("AUTH".equalsIgnoreCase(cleanReq)) {
            return cleanEntry.contains("LOGIN") || cleanEntry.contains("AUTH");
        }
        if ("USER".equalsIgnoreCase(cleanReq)) {
            return cleanEntry.startsWith("USER_") || cleanEntry.contains("USER");
        }
        if ("SECURITY".equalsIgnoreCase(cleanReq)) {
            return cleanEntry.contains("SECURITY") || cleanEntry.contains("PRIVILEGE")
                    || cleanEntry.contains("AUTH_STRATEGY") || cleanEntry.contains("ROLE_CONFIG");
        }
        return "SCRIPT_CONSOLE_ACCESS".equalsIgnoreCase(cleanReq)
                && "SCRIPT_CONSOLE_ACCESSED".equalsIgnoreCase(cleanEntry);
    }

    private int getBatchSize() {
        AuditLoggerConfiguration config = getConfigurationSafely();
        return config != null ? config.getBatchWriteSize() : DEFAULT_BATCH_SIZE;
    }

    // --- Load from disk on startup ---

    private void loadRecentLogs() {
        try {
            List<File> files = listAuditLogFiles();
            List<AuditLogEntry> recentEntries = new ArrayList<>(MAX_ENTRIES_IN_MEMORY);

            // Scan from newest file to oldest so startup stays bounded on large multi-year archives
            for (int i = files.size() - 1; i >= 0; i--) {
                File file = files.get(i);
                ArrayDeque<AuditLogEntry> fileEntries = new ArrayDeque<>(MAX_ENTRIES_IN_MEMORY);
                loadEntriesFromFile(file, fileEntries, MAX_ENTRIES_IN_MEMORY, null, null, null, null);
                if (!fileEntries.isEmpty()) {
                    int remaining = MAX_ENTRIES_IN_MEMORY - recentEntries.size();
                    while (fileEntries.size() > remaining) {
                        fileEntries.removeFirst();
                    }
                    recentEntries.addAll(fileEntries);
                }
                if (recentEntries.size() >= MAX_ENTRIES_IN_MEMORY) {
                    break;
                }
            }

            recentEntries.sort(Comparator.comparingLong(AuditLogEntry::getTimestamp));

            bufferLock.writeLock().lock();
            try {
                memoryBuffer.clear();
                for (AuditLogEntry entry : recentEntries) {
                    memoryBuffer.addLast(entry);
                }
            } finally {
                bufferLock.writeLock().unlock();
            }
            LOGGER.info("Loaded " + memoryBuffer.size() + " recent audit log entries from disk");
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Failed to load audit logs from disk", e);
        }
    }

    private AuditLogEntry parseJsonLine(String line) {
        try {
            JsonObject obj = JsonParser.parseString(line).getAsJsonObject();
            String user = getStr(obj, "user", "SYSTEM");
            String action = getStr(obj, "action", "UNKNOWN");
            String target = getStr(obj, "target", "unknown");
            String details = getStr(obj, "details", "");

            if (action.isEmpty() || "UNKNOWN".equals(action)) return null;

            // Restore original timestamp from persisted epoch millis
            long ts = System.currentTimeMillis();
            if (obj.has("timestampMs") && !obj.get("timestampMs").isJsonNull()) {
                ts = obj.get("timestampMs").getAsLong();
            }

            AuditLogEntry entry = new AuditLogEntry(user, action, target, details, ts);
            if (obj.has("sourceIp")) entry.setSourceIp(getStr(obj, "sourceIp", null));
            if (obj.has("authMethod")) entry.setAuthMethod(getStr(obj, "authMethod", null));
            if (obj.has("triggerType")) entry.setTriggerType(getStr(obj, "triggerType", null));
            if (obj.has("sessionId")) entry.setSessionId(getStr(obj, "sessionId", null));
            if (obj.has("userAgent")) entry.setUserAgent(getStr(obj, "userAgent", null));
            if (obj.has("severity")) entry.setSeverity(getStr(obj, "severity", "INFO"));
            return entry;
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Failed to parse JSON log line", e);
            return null;
        }
    }

    private AuditLogEntry parseLegacyLine(String line) {
        if (!line.startsWith("[")) return null;
        try {
            int endBracket = line.indexOf(']');
            if (endBracket < 0) return null;
            String rest = line.substring(endBracket + 1).trim();
            String[] parts = rest.split("\\|", 5);
            if (parts.length >= 4) {
                return new AuditLogEntry(parts[0].trim(), parts[1].trim(),
                        parts[2].trim(), parts[3].trim());
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static String getStr(JsonObject obj, String key, String defaultVal) {
        if (!obj.has(key) || obj.get(key).isJsonNull()) return defaultVal;
        String val = obj.get(key).getAsString();
        return (val != null && !val.isEmpty()) ? val : defaultVal;
    }
}
