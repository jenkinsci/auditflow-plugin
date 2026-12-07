package io.jenkins.plugins.auditlogger;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.Writer;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditLogStorageRotationRegressionTest {

    private static final Gson GSON = new GsonBuilder()
            .registerTypeAdapter(AuditLogEntry.class, new AuditLogEntrySerializer())
            .disableHtmlEscaping()
            .create();

    @Test
    @SuppressWarnings("unchecked")
    void loadEntriesFromDiskIncludesLegacyAndDailyRotatedFilesInTimestampOrder() throws Exception {
        Path tempDir = Files.createTempDirectory("auditflow-storage-order");
        AuditLogStorage storage = newStorage();

        try {
            Path logsDir = Files.createDirectories(tempDir.resolve("auditflow-logs"));

            writeJsonLine(logsDir.resolve("audit.20260507-022816.jsonl"), entry("alice", "LOGIN", 1_746_604_800_000L));
            writeJsonLine(logsDir.resolve("audit_2026-05-08_1.jsonl"), entry("bob", "JOB_CONFIG_UPDATED", 1_746_691_200_000L));
            writeJsonLine(logsDir.resolve("audit.jsonl"), entry("charlie", "BUILD_COMPLETED", 1_746_777_600_000L));

            Method loadEntries = AuditLogStorage.class.getDeclaredMethod(
                    "loadEntriesFromDisk", java.io.File.class, String.class, String.class, Long.class, Long.class);
            loadEntries.setAccessible(true);

            List<AuditLogEntry> entries = (List<AuditLogEntry>) loadEntries.invoke(
                    storage, logsDir.toFile(), null, null, null, null);

            assertEquals(3, entries.size());
            assertEquals("alice", entries.get(0).getUsername());
            assertEquals("bob", entries.get(1).getUsername());
            assertEquals("charlie", entries.get(2).getUsername());
            assertTrue(entries.get(0).getTimestamp() < entries.get(1).getTimestamp());
            assertTrue(entries.get(1).getTimestamp() < entries.get(2).getTimestamp());
        } finally {
            storage.shutdown();
        }
    }

    @Test
    void rotateLogFileUsesDailyArchiveNameForFirstSegment() throws Exception {
        Path tempDir = Files.createTempDirectory("auditflow-day-rotation");
        AuditLogStorage storage = newStorage();

        try {
            Path logsDir = Files.createDirectories(tempDir.resolve("auditflow-logs"));
            LocalDate day = LocalDate.of(2026, 5, 8);

            writeJsonLine(logsDir.resolve("audit.jsonl"), entry("alice", "LOGIN", toEpochMillis(day, 10)));

            Method rotateLogFile = AuditLogStorage.class.getDeclaredMethod("rotateLogFile", java.io.File.class, LocalDate.class);
            rotateLogFile.setAccessible(true);
            rotateLogFile.invoke(storage, logsDir.resolve("audit.jsonl").toFile(), day);

            assertTrue(Files.exists(logsDir.resolve("audit_2026-05-08.jsonl")));
            assertFalse(Files.exists(logsDir.resolve("audit.jsonl")));
        } finally {
            storage.shutdown();
        }
    }

    @Test
    void rotateLogFileUsesNumberedSuffixWhenDayAlreadyHasArchive() throws Exception {
        Path tempDir = Files.createTempDirectory("auditflow-size-rotation");
        AuditLogStorage storage = newStorage();

        try {
            Path logsDir = Files.createDirectories(tempDir.resolve("auditflow-logs"));
            LocalDate day = LocalDate.of(2026, 5, 9);

            writeJsonLine(logsDir.resolve("audit_2026-05-09.jsonl"), entry("archived", "LOGIN", toEpochMillis(day, 8)));
            writeJsonLine(logsDir.resolve("audit.jsonl"), entry("active", "BUILD_STARTED", toEpochMillis(day, 9)));

            Method rotateLogFile = AuditLogStorage.class.getDeclaredMethod("rotateLogFile", java.io.File.class, LocalDate.class);
            rotateLogFile.setAccessible(true);
            rotateLogFile.invoke(storage, logsDir.resolve("audit.jsonl").toFile(), day);

            assertTrue(Files.exists(logsDir.resolve("audit_2026-05-09_1.jsonl")));
            assertFalse(Files.exists(logsDir.resolve("audit.jsonl")));
        } finally {
            storage.shutdown();
        }
    }

    @Test
    void pruneExpiredLogFilesDeletesArchivesOlderThanRetentionWindow() throws Exception {
        Path tempDir = Files.createTempDirectory("auditflow-retention");
        AuditLogStorage storage = newStorage();

        try {
            Path logsDir = Files.createDirectories(tempDir.resolve("auditflow-logs"));
            LocalDate today = LocalDate.now(ZoneOffset.UTC);
            LocalDate expiredDay = today.minusDays(8);
            LocalDate keptDay = today.minusDays(2);

            writeJsonLine(logsDir.resolve(legacyRotatedName(expiredDay, "010000")), entry("expired", "LOGIN", toEpochMillis(expiredDay, 1)));
            writeJsonLine(logsDir.resolve("audit_" + keptDay + ".jsonl"), entry("kept", "LOGIN", toEpochMillis(keptDay, 1)));
            writeJsonLine(logsDir.resolve("audit.jsonl"), entry("oldActive", "LOGIN", toEpochMillis(expiredDay, 1)));

            Method pruneExpired = AuditLogStorage.class.getDeclaredMethod(
                    "pruneExpiredLogFiles", java.io.File.class, int.class);
            pruneExpired.setAccessible(true);
            pruneExpired.invoke(storage, logsDir.toFile(), 5);

            assertFalse(Files.exists(logsDir.resolve("audit_" + expiredDay + ".jsonl")));
            assertTrue(Files.exists(logsDir.resolve("audit_" + keptDay + ".jsonl")));
            assertTrue(Files.exists(logsDir.resolve("audit.jsonl")), "Active audit.jsonl must never be deleted by retention pruning");
        } finally {
            storage.shutdown();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void scriptConsoleAccessFilterMatchesLegacyActionName() throws Exception {
        Path tempDir = Files.createTempDirectory("auditflow-script-access-filter");
        AuditLogStorage storage = newStorage();

        try {
            Path logsDir = Files.createDirectories(tempDir.resolve("auditflow-logs"));

            writeJsonLine(logsDir.resolve("audit.jsonl"), entry("alice", "SCRIPT_CONSOLE_ACCESSED", 1_746_691_200_000L));
            writeJsonLine(logsDir.resolve("audit.jsonl"), entry("alice", "SCRIPT_CONSOLE_ACCESS", 1_746_691_201_000L));

            Method loadEntries = AuditLogStorage.class.getDeclaredMethod(
                    "loadEntriesFromDisk", java.io.File.class, String.class, String.class, Long.class, Long.class);
            loadEntries.setAccessible(true);

            List<AuditLogEntry> entries = (List<AuditLogEntry>) loadEntries.invoke(
                    storage, logsDir.toFile(), null, "SCRIPT_CONSOLE_ACCESS", null, null);

            assertEquals(2, entries.size());
            assertEquals("SCRIPT_CONSOLE_ACCESSED", entries.get(0).getAction());
            assertEquals("SCRIPT_CONSOLE_ACCESS", entries.get(1).getAction());
        } finally {
            storage.shutdown();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void loadEntriesFromDiskSkipsRotatedFilesOutsideDateRange() throws Exception {
        Path tempDir = Files.createTempDirectory("auditflow-date-prune");
        AuditLogStorage storage = newStorage();

        try {
            Path logsDir = Files.createDirectories(tempDir.resolve("auditflow-logs"));

            // Out-of-range file with an entry that WOULD fall out or even contain malformed data if read:
            // use a date far outside the requested window and put an entry whose timestamp matches window
            // to prove file-level skipping avoided opening this file at all.
            LocalDate oldDay = LocalDate.of(2026, 1, 5);
            LocalDate targetDay = LocalDate.of(2026, 5, 10);
            long startMs = targetDay.atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli();
            long endMs = targetDay.plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli() - 1;

            writeJsonLine(logsDir.resolve("audit_" + oldDay + ".jsonl"),
                    entry("should-be-skipped", "LOGIN", startMs + 1000));
            writeJsonLine(logsDir.resolve("audit_" + targetDay + ".jsonl"),
                    entry("in-range", "LOGIN", startMs + 2000));

            Method loadEntries = AuditLogStorage.class.getDeclaredMethod(
                    "loadEntriesFromDisk", java.io.File.class, String.class, String.class, Long.class, Long.class);
            loadEntries.setAccessible(true);

            List<AuditLogEntry> entries = (List<AuditLogEntry>) loadEntries.invoke(
                    storage, logsDir.toFile(), null, null, startMs, endMs);

            assertEquals(1, entries.size());
            assertEquals("in-range", entries.get(0).getUsername());
        } finally {
            storage.shutdown();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void oversizedRotatedSegmentSuffixDoesNotCrashListing() throws Exception {
        Path tempDir = Files.createTempDirectory("auditflow-large-segment");
        AuditLogStorage storage = newStorage();

        try {
            Path logsDir = Files.createDirectories(tempDir.resolve("auditflow-logs"));
            Files.createFile(logsDir.resolve("audit_2026-05-08_999999999999.jsonl"));
            Files.createFile(logsDir.resolve("audit_2026-05-08_1.jsonl"));

            Method listFiles = AuditLogStorage.class.getDeclaredMethod("listAuditLogFiles", java.io.File.class);
            listFiles.setAccessible(true);
            List<java.io.File> listed = (List<java.io.File>) listFiles.invoke(storage, logsDir.toFile());

            assertEquals(2, listed.size());
            assertEquals("audit_2026-05-08_1.jsonl", listed.get(0).getName());
        } finally {
            storage.shutdown();
        }
    }

    @Test
    void closeWriterStillClosesStreamWhenFlushThrows() throws Exception {
        AuditLogStorage storage = newStorage();
        AtomicBoolean closed = new AtomicBoolean(false);
        try {
            Writer failingWriter = new Writer() {
                @Override public void write(char[] cbuf, int off, int len) {}
                @Override public void flush() throws IOException { throw new IOException("disk full"); }
                @Override public void close() { closed.set(true); }
            };

            Field writerField = AuditLogStorage.class.getDeclaredField("currentWriter");
            writerField.setAccessible(true);
            writerField.set(storage, new BufferedWriter(failingWriter));

            Method closeWriter = AuditLogStorage.class.getDeclaredMethod("closeWriter");
            closeWriter.setAccessible(true);
            closeWriter.invoke(storage);

            assertTrue(closed.get(), "closeWriter must close the underlying stream even if flush fails");
            assertNull(writerField.get(storage));
        } finally {
            storage.shutdown();
        }
    }

    private static AuditLogStorage newStorage() throws Exception {
        Constructor<AuditLogStorage> constructor = AuditLogStorage.class.getDeclaredConstructor();
        constructor.setAccessible(true);
        return constructor.newInstance();
    }

    private static AuditLogEntry entry(String user, String action, long timestamp) {
        return new AuditLogEntry(user, action, "jenkins", "rotation regression", timestamp);
    }

    private static long toEpochMillis(LocalDate date, int hourUtc) {
        return date.atTime(hourUtc, 0).toInstant(ZoneOffset.UTC).toEpochMilli();
    }

    private static void writeJsonLine(Path file, AuditLogEntry entry) throws IOException {
        Files.writeString(file,
                GSON.toJson(entry) + System.lineSeparator(),
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND);
    }

    private static String legacyRotatedName(LocalDate date, String time) {
        return "audit." + date.format(DateTimeFormatter.BASIC_ISO_DATE) + "-" + time + ".jsonl";
    }
}