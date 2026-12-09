package io.jenkins.plugins.auditlogger;

import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ScheduledExecutorService;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

@WithJenkins
class LogRotationServiceTest {

    @Test
    void testLogRotationServiceDelegatesToStorageAndPreservesActiveFile(JenkinsRule j) throws Exception {
        AuditLogStorage storage = AuditLogStorage.getInstance();
        File logsDir = new File(j.jenkins.getRootDir(), "auditflow-logs");
        logsDir.mkdirs();

        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd");
        LocalDate now = LocalDate.now(ZoneOffset.UTC);

        // Active file - must never be deleted
        File activeFile = new File(logsDir, "audit.jsonl");
        activeFile.createNewFile();

        // Expired rotated file (100 days old)
        File oldRotated = new File(logsDir, "audit_" + formatter.format(now.minusDays(100)) + ".jsonl");
        oldRotated.createNewFile();

        // Recent rotated file (10 days old)
        File recentRotated = new File(logsDir, "audit_" + formatter.format(now.minusDays(10)) + ".jsonl");
        recentRotated.createNewFile();

        LogRotationService service = new LogRotationService();
        service.deleteOldLogs(30);

        assertTrue(activeFile.exists(), "Active audit.jsonl must never be deleted");
        assertTrue(recentRotated.exists(), "Recent rotated file within 30-day retention must be retained");
        assertFalse(oldRotated.exists(), "Expired rotated file older than 30 days must be pruned");
    }

    @Test
    void activeLogIsSplitWhenItPassesTheConfiguredMaxSize(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration.get().setMaxLogFileSizeMB(1);
        File logsDir = newLogsDir(j);
        AuditLogStorage storage = newStorage();

        queueEntries(storage, 3000);
        drain(storage);

        assertTrue(rotatedFiles(logsDir).length >= 2, "audit.jsonl should have been archived at least twice");
        assertTrue(new File(logsDir, "audit.jsonl").length() < 1024 * 1024 + 4096,
                "the active file must stay close to the configured maximum");
    }

    @Test
    void failedRotationIsLoggedOnceAtWarningInsteadOfOnEveryEntry(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration.get().setMaxLogFileSizeMB(1);
        File logsDir = newLogsDir(j);
        AuditLogStorage storage = newStorage();
        queueEntries(storage, 200);
        drain(storage);

        List<LogRecord> records = new ArrayList<>();
        Handler handler = new Handler() {
            @Override public void publish(LogRecord record) { records.add(record); }
            @Override public void flush() { }
            @Override public void close() { }
        };
        Logger logger = Logger.getLogger(AuditLogStorage.class.getName());
        logger.addHandler(handler);
        try {
            makeReadOnly(logsDir);
            for (int i = 0; i < 10; i++) {
                queueEntries(storage, 300);
                drain(storage);
            }
        } finally {
            logger.removeHandler(handler);
            logsDir.setWritable(true);
        }

        assertTrue(new File(logsDir, "audit.jsonl").length() > 1024 * 1024, "rotation could not run, so the file grew");
        long failures = records.stream()
                .filter(r -> r.getMessage() != null && r.getMessage().contains("Failed to rotate"))
                .count();
        assertEquals(1, failures, "one failed move must not be reported again for every following entry");
        assertTrue(records.stream().anyMatch(r -> r.getLevel() == Level.WARNING
                && r.getMessage().contains("Failed to rotate") && r.getThrown() != null));
    }

    @Test
    void rotationResumesOnceTheFailureIsGone(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration.get().setMaxLogFileSizeMB(1);
        File logsDir = newLogsDir(j);
        AuditLogStorage storage = newStorage();
        queueEntries(storage, 200);
        drain(storage);

        makeReadOnly(logsDir);
        try {
            queueEntries(storage, 2000);
            drain(storage);
        } finally {
            logsDir.setWritable(true);
        }
        assertEquals(0, rotatedFiles(logsDir).length);

        Field retryAt = AuditLogStorage.class.getDeclaredField("rotationRetryNotBeforeMs");
        retryAt.setAccessible(true);
        retryAt.setLong(storage, 0L); // the back-off period has passed

        queueEntries(storage, 10);
        drain(storage);

        assertEquals(1, rotatedFiles(logsDir).length, "the oversized file must be archived on the next attempt");
        assertTrue(new File(logsDir, "audit.jsonl").length() < 100 * 1024);
    }

    @Test
    void writerKeepsFlushingAfterOneScheduledRunFails(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration.get().setBatchFlushIntervalSeconds(1);
        File logsDir = newLogsDir(j);
        AuditLogStorage storage = newStorage();
        storage.initialize();
        try {
            // An entry whose timestamp cannot be read makes the writer throw while it drains the queue.
            storage.addEntry(new AuditLogEntry("poison", "LOGIN", "jenkins", "poison", 1L) {
                @Override public long getTimestamp() { throw new IllegalStateException("poison entry"); }
            });
            Thread.sleep(2500); // let the scheduled run consume it and fail

            storage.addEntry(new AuditLogEntry("survivor", "LOGIN", "jenkins", "after the failed run",
                    System.currentTimeMillis()));

            File active = new File(logsDir, "audit.jsonl");
            long deadline = System.currentTimeMillis() + 10_000;
            while (System.currentTimeMillis() < deadline
                    && !(active.exists() && Files.readString(active.toPath(), StandardCharsets.UTF_8).contains("survivor"))) {
                Thread.sleep(200);
            }
            assertTrue(active.exists() && Files.readString(active.toPath(), StandardCharsets.UTF_8).contains("survivor"),
                    "the periodic writer must survive a failed run and flush later entries");
        } finally {
            Field scheduler = AuditLogStorage.class.getDeclaredField("writerScheduler");
            scheduler.setAccessible(true);
            ((ScheduledExecutorService) scheduler.get(storage)).shutdownNow();
        }
    }

    @Test
    void dailyRotationAndSizeSplittingWorkTogether(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration.get().setMaxLogFileSizeMB(1);
        File logsDir = newLogsDir(j);
        AuditLogStorage storage = newStorage();
        try {
            LocalDate day1 = LocalDate.of(2026, 12, 1);
            LocalDate day2 = LocalDate.of(2026, 12, 2);
            long day1BaseMs = day1.atTime(10, 0).toInstant(ZoneOffset.UTC).toEpochMilli();
            long day2BaseMs = day2.atTime(10, 0).toInstant(ZoneOffset.UTC).toEpochMilli();

            // Write enough Day 1 entries (~2.2 MB) to trigger multiple size-based splits
            String details = "d".repeat(1000);
            for (int i = 0; i < 2000; i++) {
                storage.addEntry(new AuditLogEntry("user", "LOGIN", "jenkins", details, day1BaseMs + i));
            }
            drain(storage);

            assertTrue(Files.exists(new File(logsDir, "audit_2026-12-01.jsonl").toPath()),
                    "First Day 1 segment must exist");
            assertTrue(Files.exists(new File(logsDir, "audit_2026-12-01_1.jsonl").toPath()),
                    "Second Day 1 split segment must exist");

            // Now Day 2 entries arrive: Day 1 remainder rotates to _2, then Day 2 splits on size
            for (int i = 0; i < 1500; i++) {
                storage.addEntry(new AuditLogEntry("user", "LOGIN", "jenkins", details, day2BaseMs + i));
            }
            drain(storage);

            assertTrue(Files.exists(new File(logsDir, "audit_2026-12-01_2.jsonl").toPath()),
                    "Day 1 active remainder must archive cleanly on Day 2 rollover");
            assertTrue(Files.exists(new File(logsDir, "audit_2026-12-02.jsonl").toPath()),
                    "Day 2 must split into its own dated segment when passing max size");
            assertTrue(new File(logsDir, "audit.jsonl").length() <= 1024 * 1024 + 4096,
                    "Active audit.jsonl must remain bounded after Day 2 splits");
        } finally {
            shutdownScheduler(storage);
        }
    }

    @Test
    void retentionSurvivesStartupBeforeConfigLoadsAndHonorsLoadedConfig(JenkinsRule j) throws Exception {
        File logsDir = newLogsDir(j);
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd");
        LocalDate now = LocalDate.now(ZoneOffset.UTC);

        // Archive 100 days old (> 90-day default, within 365-day compliance retention)
        File complianceArchive = new File(logsDir, "audit_" + formatter.format(now.minusDays(100)) + ".jsonl");
        Files.writeString(complianceArchive.toPath(), "{\"action\":\"LOGIN\"}" + System.lineSeparator(), StandardCharsets.UTF_8);

        AuditLogStorage storage = newStorage();
        try {
            // Null config (simulating startup before SYSTEM_CONFIG_LOADED) must not delete 100-day archive
            Method pruneConfig = AuditLogStorage.class.getDeclaredMethod("pruneExpiredLogFiles", AuditLoggerConfiguration.class);
            pruneConfig.setAccessible(true);
            pruneConfig.invoke(storage, new Object[]{null});
            assertTrue(complianceArchive.exists(), "100-day archive must not be deleted when config is not yet loaded");

            // Applying loaded 365-day config must still retain 100-day archive
            AuditLoggerConfiguration cfg = AuditLoggerConfiguration.get();
            cfg.setLogRetentionDays(365);
            storage.onConfigurationLoaded(cfg);
            assertTrue(complianceArchive.exists(), "100-day archive must be kept when retention is 365 days");

            // Applying 30-day config once loaded should prune 100-day archive
            cfg.setLogRetentionDays(30);
            storage.onConfigurationLoaded(cfg);
            assertFalse(complianceArchive.exists(), "100-day archive should be pruned once 30-day config is applied");
        } finally {
            shutdownScheduler(storage);
        }
    }

    @Test
    void startupLoadRecentLogsCapsMemoryBufferToMaxEntries(JenkinsRule j) throws Exception {
        File logsDir = newLogsDir(j);
        AuditLogStorage storage = newStorage();
        try {
            StringBuilder oldChunk = new StringBuilder();
            long baseTs = 1_750_000_000_000L;
            for (int i = 0; i < 6000; i++) {
                oldChunk.append("{\"timestampMs\":").append(baseTs + i)
                        .append(",\"user\":\"u1\",\"action\":\"LOGIN\",\"target\":\"jenkins\",\"details\":\"old\"}\n");
            }
            Files.writeString(new File(logsDir, "audit_2025-06-15.jsonl").toPath(), oldChunk.toString(), StandardCharsets.UTF_8);

            StringBuilder newChunk = new StringBuilder();
            for (int i = 6000; i < 12500; i++) {
                newChunk.append("{\"timestampMs\":").append(baseTs + i)
                        .append(",\"user\":\"u2\",\"action\":\"LOGIN\",\"target\":\"jenkins\",\"details\":\"new\"}\n");
            }
            Files.writeString(new File(logsDir, "audit.jsonl").toPath(), newChunk.toString(), StandardCharsets.UTF_8);

            Method loadRecentLogs = AuditLogStorage.class.getDeclaredMethod("loadRecentLogs");
            loadRecentLogs.setAccessible(true);
            loadRecentLogs.invoke(storage);

            Field bufferField = AuditLogStorage.class.getDeclaredField("memoryBuffer");
            bufferField.setAccessible(true);
            java.util.Collection<?> buffer = (java.util.Collection<?>) bufferField.get(storage);
            assertEquals(10_000, buffer.size(), "Startup buffer must stay bounded at MAX_ENTRIES_IN_MEMORY");

            @SuppressWarnings("unchecked")
            AuditLogEntry first = ((java.util.ArrayDeque<AuditLogEntry>) buffer).peekFirst();
            @SuppressWarnings("unchecked")
            AuditLogEntry last = ((java.util.ArrayDeque<AuditLogEntry>) buffer).peekLast();
            assertEquals(baseTs + 2500, first.getTimestamp());
            assertEquals(baseTs + 12499, last.getTimestamp());
        } finally {
            shutdownScheduler(storage);
        }
    }

    private static void shutdownScheduler(AuditLogStorage storage) throws Exception {
        Field scheduler = AuditLogStorage.class.getDeclaredField("writerScheduler");
        scheduler.setAccessible(true);
        ((ScheduledExecutorService) scheduler.get(storage)).shutdownNow();
    }

    private static File newLogsDir(JenkinsRule j) {
        File logsDir = new File(j.jenkins.getRootDir(), "auditflow-logs");
        assertTrue(logsDir.isDirectory() || logsDir.mkdirs());
        return logsDir;
    }

    private static File[] rotatedFiles(File logsDir) {
        File[] files = logsDir.listFiles((dir, name) -> name.startsWith("audit_") && name.endsWith(".jsonl"));
        return files == null ? new File[0] : files;
    }

    private static void makeReadOnly(File dir) throws Exception {
        dir.setWritable(false);
        File probe = new File(dir, "probe");
        boolean stillWritable;
        try {
            stillWritable = probe.createNewFile();
        } catch (IOException e) {
            stillWritable = false;
        }
        probe.delete();
        assumeFalse(stillWritable, "directory permissions are not enforced here (root or Windows)");
    }

    private static AuditLogStorage newStorage() throws Exception {
        Constructor<AuditLogStorage> constructor = AuditLogStorage.class.getDeclaredConstructor();
        constructor.setAccessible(true);
        return constructor.newInstance();
    }

    private static void queueEntries(AuditLogStorage storage, int count) {
        String details = "x".repeat(1000);
        for (int i = 0; i < count; i++) {
            storage.addEntry(new AuditLogEntry("user", "LOGIN", "jenkins", details, System.currentTimeMillis()));
        }
    }

    private static void drain(AuditLogStorage storage) throws Exception {
        Method drain = AuditLogStorage.class.getDeclaredMethod("drainWriteQueue");
        drain.setAccessible(true);
        for (int i = 0; i < 40; i++) { // each call writes at most four batches
            drain.invoke(storage);
        }
    }
}
