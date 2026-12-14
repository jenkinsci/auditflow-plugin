package io.jenkins.plugins.auditlogger;

import hudson.tasks.Mailer;
import hudson.util.FormValidation;
import io.jenkins.plugins.auditlogger.AnomalyDetector.AnomalyAlert;
import io.jenkins.plugins.auditlogger.AnomalyDetector.AnomalyType;
import jakarta.mail.internet.MimeMessage;
import jenkins.model.Jenkins;
import org.htmlunit.FailingHttpStatusCodeException;
import org.htmlunit.HttpMethod;
import org.htmlunit.WebRequest;
import org.htmlunit.WebResponse;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

@WithJenkins
class EmailDispatcherTest {

    @Test
    void testDynamicSubjectAndShortBodyWithIdentifierAndSignature(JenkinsRule j) {
        AuditLoggerConfiguration config = new AuditLoggerConfiguration();
        config.setEmailEnvironmentIdentifier("PROD Jenkins");
        config.setEmailCustomMessage("Escalate critical security findings to Tier-2.");
        config.setEmailSignature("SecOps Platform\nOn-Call: #secops");
        config.setDisplayTimeZoneId("Asia/Kolkata");

        long ts = Instant.parse("2026-12-12T10:30:00Z").toEpochMilli();
        AnomalyAlert alert = new AnomalyAlert(
                AnomalyType.ADMIN_PRIVILEGE_CHANGE,
                "alice",
                "Administrative permission or security configuration change detected: matrix updated",
                "CRITICAL",
                ts);

        String subject = EmailDispatcher.buildAnomalySubject(alert, config);
        assertEquals("[PROD Jenkins] CRITICAL: Admin Privilege / Security Change - alice", subject);
        assertFalse(subject.contains("[AuditFlow]"));
        assertFalse(subject.contains("Suspicious login attempts"));

        String body = EmailDispatcher.buildAnomalyBody(alert, config, "https://jenkins.prod.example.com/");
        assertTrue(body.startsWith("Escalate critical security findings to Tier-2.\n\nAlert: Admin Privilege / Security Change (CRITICAL)\n"));
        assertTrue(body.contains("User: alice | Time: 2026-12-12 16:00:00 IST"));
        assertTrue(body.contains("Details: Administrative permission or security configuration change detected: matrix updated"));
        assertTrue(body.contains("Logs: https://jenkins.prod.example.com/manage/auditflow-logs/"));
        assertTrue(body.endsWith("--\nSecOps Platform\nOn-Call: #secops\n"));
        assertFalse(body.contains("Jenkins URL:"));
    }

    @Test
    void testOptionalIdentifierDefaultSignatureBlankSignatureAndConciseDetails(JenkinsRule j) {
        AuditLoggerConfiguration config = new AuditLoggerConfiguration();
        // Default state: AuditFlow subject label, empty custom message, default Ops signature
        assertEquals("AuditFlow", config.getEmailEnvironmentIdentifier());
        assertEquals("", config.getEmailCustomMessage());
        assertEquals("Thanks,\nJenkins Operations Team", config.getEmailSignature());

        String longDetails = "x".repeat(400);
        AnomalyAlert alert = new AnomalyAlert(
                AnomalyType.UNUSUAL_IP,
                "bob",
                longDetails,
                "HIGH",
                Instant.parse("2026-12-12T10:30:00Z").toEpochMilli());

        String subject = EmailDispatcher.buildAnomalySubject(alert, config);
        assertEquals("[AuditFlow] HIGH: Unusual IP Address Activity - bob", subject);
        assertFalse(subject.startsWith("[]"));

        // Explicitly clearing identifier falls back to [AuditFlow]
        config.setEmailEnvironmentIdentifier("");
        assertEquals("[AuditFlow] HIGH: Unusual IP Address Activity - bob",
                EmailDispatcher.buildAnomalySubject(alert, config));

        String body = EmailDispatcher.buildAnomalyBody(alert, config, "");
        assertTrue(body.startsWith("Alert: Unusual IP Address Activity (HIGH)\n"));
        assertFalse(body.contains("Your custom message goes here."));
        assertFalse(body.contains("Logs:"));
        assertTrue(body.contains("Details: " + "x".repeat(277) + "..."));
        assertTrue(body.endsWith("--\nThanks,\nJenkins Operations Team\n"));

        // Explicitly cleared signature omits footer cleanly
        config.setEmailSignature("");
        String bodyWithoutSig = EmailDispatcher.buildAnomalyBody(alert, config, "");
        assertFalse(bodyWithoutSig.contains("\n--\n"));
    }

    @Test
    void testSubjectSanitizesControlCharacters(JenkinsRule j) {
        AuditLoggerConfiguration config = new AuditLoggerConfiguration();
        config.setEmailEnvironmentIdentifier("NPROD\r\nBcc: evil@attacker.com");

        AnomalyAlert alert = new AnomalyAlert(
                AnomalyType.BRUTE_FORCE_LOGIN,
                "user\nHeader: injected",
                "failed attempts",
                "CRITICAL");

        String subject = EmailDispatcher.buildAnomalySubject(alert, config);
        assertFalse(subject.contains("\r"));
        assertFalse(subject.contains("\n"));
        assertTrue(subject.startsWith("[NPROD Bcc: evil@attacker.com] CRITICAL:"));
        assertFalse(subject.contains("[AuditFlow]"));
    }

    @Test
    void testShouldSendEmailHonorsCriticalCheckboxAndFilter(JenkinsRule j) {
        AuditLoggerConfiguration config = new AuditLoggerConfiguration();
        config.setEnableEmailAlerts(true);
        config.setAlertEmailAddresses("secops@example.com");

        // By default, anomalies send and direct audit logs do NOT
        assertTrue(EmailDispatcher.shouldSendEmail(config, "ANOMALY", "HIGH", "UNUSUAL_IP"));
        assertFalse(EmailDispatcher.shouldSendEmail(config, "AUDIT_LOG", "CRITICAL", "SCRIPT_CONSOLE_ACCESS"));

        // Enabling Critical audit checkbox enables CRITICAL direct logs, NOT HIGH/INFO logs
        config.setEnableCriticalEmailAlerts(true);
        assertTrue(EmailDispatcher.shouldSendEmail(config, "AUDIT_LOG", "CRITICAL", "SCRIPT_CONSOLE_ACCESS"));
        assertFalse(EmailDispatcher.shouldSendEmail(config, "AUDIT_LOG", "HIGH", "JOB_DELETED"));
        assertFalse(EmailDispatcher.shouldSendEmail(config, "AUDIT_LOG", "INFO", "CREDENTIAL_CREATED"));

        // Filter narrows both anomaly and critical logs using shared webhook semantics
        config.setEmailAlertFilter("BRUTE_FORCE_LOGIN, CATEGORY:SECURITY");
        assertTrue(EmailDispatcher.shouldSendEmail(config, "ANOMALY", "CRITICAL", "BRUTE_FORCE_LOGIN"));
        assertFalse(EmailDispatcher.shouldSendEmail(config, "ANOMALY", "HIGH", "UNUSUAL_IP"));
        assertTrue(EmailDispatcher.shouldSendEmail(config, "AUDIT_LOG", "CRITICAL", "SCRIPT_CONSOLE_ACCESS"));
        assertTrue(EmailDispatcher.shouldSendEmail(config, "AUDIT_LOG", "CRITICAL", "[CLI] SYSTEM_RESTART"));
        assertFalse(EmailDispatcher.shouldSendEmail(config, "AUDIT_LOG", "CRITICAL", "FAILED_LOGIN"));
    }

    @Test
    void testAsyncCriticalAuditLogDispatchIsNonBlocking(JenkinsRule j) throws Exception {
        ExecutorService executor = Executors.newSingleThreadExecutor();
        CountDownLatch enteredSender = new CountDownLatch(1);
        CountDownLatch allowSenderFinish = new CountDownLatch(1);
        List<MimeMessage> sent = new CopyOnWriteArrayList<>();

        EmailDispatcher dispatcher = new EmailDispatcher(executor, msg -> {
            enteredSender.countDown();
            if (!allowSenderFinish.await(5, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Timed out waiting to release test sender");
            }
            sent.add(msg);
        });

        try {
            AuditLoggerConfiguration config = new AuditLoggerConfiguration();
            config.setEnableEmailAlerts(true);
            config.setAlertEmailAddresses("secops@example.com");
            config.setEmailEnvironmentIdentifier("NPROD Jenkins");
            config.setEmailCustomMessage("Review console activity immediately.");
            config.setEmailSignature("Audit Team");
            config.setEnableCriticalEmailAlerts(true);
            config.setEmailAlertFilter("SCRIPT_CONSOLE_ACCESS");

            AuditLogEntry entry = new AuditLogEntry(
                    "alice", "SCRIPT_CONSOLE_ACCESS", "RemotingDiagnostics", "println('hello')");
            entry.setSeverity("CRITICAL");

            // Must return immediately without waiting for SMTP send
            dispatcher.dispatchAuditLog(entry, config);
            assertEquals(0, sent.size(), "dispatchAuditLog must not block caller waiting on SMTP");
            assertTrue(enteredSender.await(3, TimeUnit.SECONDS), "Worker thread should start SMTP send");

            allowSenderFinish.countDown();
            executor.shutdown();
            assertTrue(executor.awaitTermination(3, TimeUnit.SECONDS));

            assertEquals(1, sent.size());
            MimeMessage msg = sent.get(0);
            assertEquals("[NPROD Jenkins] CRITICAL: SCRIPT_CONSOLE_ACCESS - alice", msg.getSubject());
            String content = msg.getContent().toString();
            assertTrue(content.startsWith("Review console activity immediately.\n\nAlert: CRITICAL Audit Event (SCRIPT_CONSOLE_ACCESS)\n"));
            assertTrue(content.contains("Alert: CRITICAL Audit Event (SCRIPT_CONSOLE_ACCESS)"));
            assertTrue(content.contains("User: alice | Target: RemotingDiagnostics"));
            assertTrue(content.contains("Details: println('hello')"));
            assertTrue(content.endsWith("--\nAudit Team\n"));
        } finally {
            allowSenderFinish.countDown();
            dispatcher.shutdown();
        }
    }

    @Test
    void testMinimalTestEmailFormattingAndValidation(JenkinsRule j) throws Exception {
        List<MimeMessage> sent = new CopyOnWriteArrayList<>();
        EmailDispatcher dispatcher = new EmailDispatcher(Executors.newSingleThreadExecutor(), sent::add);
        try {
            FormValidation missing = dispatcher.sendTestEmail(
                    "  ", "PROD Jenkins", "", "Thanks,\nJenkins Operations Team");
            assertEquals(FormValidation.Kind.ERROR, missing.kind);

            FormValidation invalid = dispatcher.sendTestEmail(
                    "not-an-email", "PROD Jenkins", "", "Thanks,\nJenkins Operations Team");
            assertEquals(FormValidation.Kind.ERROR, invalid.kind);

            FormValidation ok = dispatcher.sendTestEmail(
                    "secops@example.com, admin@example.com",
                    "PROD Jenkins",
                    "Critical cluster alert check.",
                    "Platform Team");
            assertEquals(FormValidation.Kind.OK, ok.kind);
            assertEquals(1, sent.size());

            MimeMessage msg = sent.get(0);
            assertEquals(
                    "[PROD Jenkins] Sample Severity: Sample Alert Type - Sample Info (Test Alert)",
                    msg.getSubject());
            String content = msg.getContent().toString();
            assertTrue(content.startsWith("Critical cluster alert check.\n\nAlert: Sample Alert Type (Sample Severity)\n"));
            assertTrue(content.contains("User: example-user | Time: "));
            assertTrue(content.contains("Details: This is a sample alert message preview from Jenkins AuditFlow."));
            assertTrue(content.contains("/manage/auditflow-logs/"));
            assertTrue(content.endsWith("--\nPlatform Team\n"));

            FormValidation blankFallbackOk = dispatcher.sendTestEmail("secops@example.com", "", "", "");
            assertEquals(FormValidation.Kind.OK, blankFallbackOk.kind);
            assertEquals(2, sent.size());

            MimeMessage fallbackMsg = sent.get(1);
            assertEquals(
                    "[AuditFlow] Sample Severity: Sample Alert Type - Sample Info (Test Alert)",
                    fallbackMsg.getSubject());
            String fallbackContent = fallbackMsg.getContent().toString();
            assertTrue(fallbackContent.startsWith("Your custom message goes here.\n\nAlert: Sample Alert Type (Sample Severity)\n"));
            assertTrue(fallbackContent.endsWith("--\nYour signature goes here.\n"));
            assertFalse(fallbackMsg.getSubject().contains("CRITICAL"));
            assertFalse(fallbackMsg.getSubject().contains("Brute Force"));
            assertFalse(fallbackContent.contains("CRITICAL"));
            assertFalse(fallbackContent.contains("Brute Force"));

            FormValidation failing = new EmailDispatcher(Executors.newSingleThreadExecutor(), m -> {
                throw new RuntimeException("SMTP connection refused");
            }).sendTestEmail("secops@example.com", "", "", "");
            assertEquals(FormValidation.Kind.ERROR, failing.kind);
            assertTrue(failing.getMessage().contains("SMTP connection refused"));
        } finally {
            dispatcher.shutdown();
        }
    }

    @Test
    void testDoTestEmailAlertEndpointValidationAndAdminCheck(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        assertEquals(FormValidation.Kind.ERROR,
                config.doTestEmailAlert("bad-email", "PROD", "", "Thanks,\nJenkins Operations Team").kind);

        // Admin POST with invalid email should return validation error HTML
        JenkinsRule.WebClient adminWc = j.createWebClient();
        java.net.URL invalidUrl = adminWc.createCrumbedUrl(
                "descriptorByName/io.jenkins.plugins.auditlogger.AuditLoggerConfiguration/testEmailAlert"
                        + "?alertEmailAddresses=invalid-email");
        WebResponse invalidResp = adminWc.getPage(new WebRequest(invalidUrl, HttpMethod.POST)).getWebResponse();
        assertTrue(invalidResp.getContentAsString().contains("Invalid email"));

        // GET must be rejected due to @POST
        assertThrows(FailingHttpStatusCodeException.class,
                () -> adminWc.getPage(new WebRequest(invalidUrl, HttpMethod.GET)));

        // Non-admin POST must be rejected with 403 Forbidden
        j.jenkins.setSecurityRealm(j.createDummySecurityRealm());
        j.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                .grant(Jenkins.READ)
                .everywhere()
                .toEveryone());

        JenkinsRule.WebClient wc = j.createWebClient();
        java.net.URL postUrl = wc.createCrumbedUrl(
                "descriptorByName/io.jenkins.plugins.auditlogger.AuditLoggerConfiguration/testEmailAlert"
                        + "?alertEmailAddresses=secops@example.com");
        FailingHttpStatusCodeException failure = assertThrows(FailingHttpStatusCodeException.class,
                () -> wc.getPage(new WebRequest(postUrl, HttpMethod.POST)));
        assertEquals(403, failure.getStatusCode());
    }

    @Test
    void testSendTestEmailFailsFastWithoutConfiguredSmtpHost(JenkinsRule j) {
        Mailer.DescriptorImpl mailerDescriptor = Mailer.descriptor();
        assertNotNull(mailerDescriptor);
        String originalHost = mailerDescriptor.getSmtpHost();
        mailerDescriptor.setSmtpHost("");
        try {
            long startNanos = System.nanoTime();
            FormValidation result = EmailDispatcher.getInstance()
                    .sendTestEmail("secops@example.com", "PROD Jenkins", "Platform Team");
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);

            assertEquals(FormValidation.Kind.ERROR, result.kind);
            assertTrue(result.getMessage().contains("SMTP server"),
                    "Expected clear unconfigured SMTP error, got: " + result.getMessage());
            assertTrue(elapsedMs < 5_000L,
                    "Expected fast-fail without 60s localhost:25 timeout, took " + elapsedMs + "ms");
        } finally {
            mailerDescriptor.setSmtpHost(originalHost);
        }
    }
}
