package io.jenkins.plugins.auditlogger;

import hudson.tasks.Mailer;
import hudson.util.FormValidation;
import io.jenkins.plugins.auditlogger.AnomalyDetector.AnomalyAlert;
import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import jakarta.mail.Transport;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import jenkins.model.Jenkins;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Non-blocking asynchronous SMTP dispatcher and concise formatter for AuditFlow email alerts.
 * Supports anomaly alerts, optional CRITICAL direct audit log alerts, optional controller/environment
 * identifier prefixing, editable signatures, and test email validation.
 */
public class EmailDispatcher {
    public static final String DEFAULT_EMAIL_SUBJECT_LABEL = "AuditFlow";
    public static final String DEFAULT_EMAIL_SIGNATURE = "Thanks,\nJenkins Operations Team";

    private static final Logger LOGGER = Logger.getLogger(EmailDispatcher.class.getName());
    private static final int MAX_QUEUE_CAPACITY = 200;
    private static final int MAX_CONCISE_DETAILS_LENGTH = 280;
    private static final MailSender DEFAULT_MAIL_SENDER = Transport::send;
    private static final EmailDispatcher INSTANCE = new EmailDispatcher();

    @FunctionalInterface
    interface MailSender {
        void send(MimeMessage msg) throws Exception;
    }

    private ExecutorService executor;
    private final MailSender mailSender;

    public static EmailDispatcher getInstance() {
        return INSTANCE;
    }

    public EmailDispatcher() {
        this(createExecutor(), DEFAULT_MAIL_SENDER);
    }

    EmailDispatcher(ExecutorService executor, MailSender mailSender) {
        this.executor = executor;
        this.mailSender = mailSender != null ? mailSender : DEFAULT_MAIL_SENDER;
    }

    private static ExecutorService createExecutor() {
        ThreadFactory factory = new ThreadFactory() {
            private final AtomicInteger count = new AtomicInteger(1);

            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "AuditFlow-Email-Worker-" + count.getAndIncrement());
                t.setDaemon(true);
                return t;
            }
        };
        ThreadPoolExecutor pool = new ThreadPoolExecutor(
                1,
                2,
                60L,
                TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(MAX_QUEUE_CAPACITY),
                factory,
                new ThreadPoolExecutor.DiscardOldestPolicy());
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    synchronized ExecutorService getExecutor() {
        if (executor == null || executor.isShutdown() || executor.isTerminated()) {
            executor = createExecutor();
        }
        return executor;
    }

    /**
     * Evaluates whether an email alert should be dispatched for the given event.
     */
    public static boolean shouldSendEmail(AuditLoggerConfiguration config,
                                          String eventType,
                                          String severity,
                                          String action) {
        if (config == null || !config.isEnableEmailAlerts()) {
            return false;
        }
        String recipients = config.getAlertEmailAddresses();
        if (recipients == null || recipients.trim().isEmpty()) {
            return false;
        }
        if ("ANOMALY".equalsIgnoreCase(eventType)) {
            return WebhookEndpoint.matchesActionFilter(config.getEmailAlertFilter(), "ANOMALY", action);
        }
        if (!config.isEnableCriticalEmailAlerts()) {
            return false;
        }
        if (severity == null || !"CRITICAL".equalsIgnoreCase(severity.trim())) {
            return false;
        }
        return WebhookEndpoint.matchesActionFilter(config.getEmailAlertFilter(), "AUDIT_LOG", action);
    }

    /**
     * Enqueues a pre-built MimeMessage for asynchronous non-blocking SMTP delivery.
     *
     * @return true if accepted for background delivery, false otherwise
     */
    public boolean enqueue(MimeMessage msg) {
        if (msg == null) {
            return false;
        }
        try {
            getExecutor().execute(() -> {
                try {
                    mailSender.send(msg);
                    LOGGER.fine("Successfully sent audit email alert asynchronously");
                } catch (Exception e) {
                    LOGGER.log(Level.SEVERE, "Failed to send anomaly email alert", e);
                }
            });
            return true;
        } catch (RejectedExecutionException e) {
            LOGGER.log(Level.WARNING, "Email alert queue rejected message", e);
            return false;
        }
    }

    /**
     * Dispatches a direct CRITICAL audit log entry asynchronously if enabled and matching filters.
     */
    public void dispatchAuditLog(AuditLogEntry entry, AuditLoggerConfiguration config) {
        if (entry == null || !shouldSendEmail(config, "AUDIT_LOG", entry.getSeverity(), entry.getAction())) {
            return;
        }

        String recipients = config.getAlertEmailAddresses();
        List<String> emailErrors = AnomalyAlertValidator.validateEmailAddresses(recipients);
        List<String> criticalErrors = AnomalyAlertValidator.getCriticalErrors(emailErrors);
        if (!criticalErrors.isEmpty()) {
            LOGGER.warning("Email validation failed: " + String.join("; ", criticalErrors));
            return;
        }

        long timestampMs = entry.getTimestamp() > 0 ? entry.getTimestamp() : System.currentTimeMillis();
        String jenkinsUrl = getJenkinsRootUrl();
        String subject = buildAuditLogSubject(entry, config);
        String body = buildAuditLogBody(entry, config, timestampMs, jenkinsUrl);

        try {
            getExecutor().execute(() -> {
                try {
                    Mailer.DescriptorImpl mailerDescriptor = Mailer.descriptor();
                    if (mailerDescriptor == null) {
                        LOGGER.warning("Mailer plugin is not available. Cannot send critical audit email.");
                        return;
                    }
                    MimeMessage msg = buildMimeMessage(mailerDescriptor, recipients, subject, body);
                    mailSender.send(msg);
                    LOGGER.info("Successfully sent critical audit email alert to " + recipients);
                } catch (Exception e) {
                    LOGGER.log(Level.SEVERE, "Failed to send critical audit email alert", e);
                }
            });
        } catch (RejectedExecutionException e) {
            LOGGER.log(Level.WARNING, "Critical audit email dispatch rejected by executor", e);
        }
    }

    /**
     * Builds and synchronously sends a minimal test email for configuration validation.
     */
    public FormValidation sendTestEmail(String recipients, String identifier, String signature) {
        return sendTestEmail(recipients, identifier, null, signature);
    }

    /**
     * Builds and synchronously sends a sample-format test email for configuration validation.
     */
    public FormValidation sendTestEmail(String recipients,
                                        String identifier,
                                        String customMessage,
                                        String signature) {
        List<String> emailErrors = AnomalyAlertValidator.validateEmailAddresses(recipients);
        List<String> criticalErrors = AnomalyAlertValidator.getCriticalErrors(emailErrors);
        if (!criticalErrors.isEmpty()) {
            return FormValidation.error("Invalid email recipient(s): " + String.join("; ", criticalErrors));
        }

        try {
            Mailer.DescriptorImpl mailerDescriptor = Mailer.descriptor();
            if (mailerDescriptor == null) {
                return FormValidation.error("Jenkins Mailer plugin is not available. Configure mail settings first.");
            }
            if (this.mailSender == DEFAULT_MAIL_SENDER && !hasConfiguredSmtpHost(mailerDescriptor)) {
                return FormValidation.error(
                        "Jenkins SMTP server is not configured. Configure and save your SMTP server under Manage Jenkins -> System -> E-mail Notification before sending a test email.");
            }
            AuditLoggerConfiguration config = getConfigSafely();
            String subject = buildTestEmailSubject(identifier);
            String body = buildTestEmailBody(identifier, customMessage, signature, config, getJenkinsRootUrl());
            MimeMessage msg = buildMimeMessage(mailerDescriptor, recipients, subject, body);
            mailSender.send(msg);
            return FormValidation.ok("Test email sent to " + recipients.trim());
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Failed to send AuditFlow test email", e);
            String msg = e.getMessage() != null && !e.getMessage().trim().isEmpty()
                    ? e.getMessage().trim()
                    : e.getClass().getSimpleName();
            return FormValidation.error("Failed to send test email: " + msg);
        }
    }

    public static String buildAnomalySubject(AnomalyAlert alert, AuditLoggerConfiguration config) {
        String severity = (alert != null && alert.severity != null && !alert.severity.trim().isEmpty())
                ? alert.severity.trim().toUpperCase(Locale.ENGLISH)
                : "HIGH";
        String typeLabel = AnomalyDetector.getReadableAnomalyType(alert != null ? alert.type : null);
        String user = (alert != null && alert.user != null) ? alert.user.trim() : "";

        StringBuilder base = new StringBuilder();
        base.append(severity).append(": ").append(typeLabel);
        if (!user.isEmpty()) {
            base.append(" - ").append(user);
        }
        String identifier = config != null ? config.getEmailEnvironmentIdentifier() : "";
        return formatSubject(identifier, base.toString());
    }

    public static String buildAnomalyBody(AnomalyAlert alert, AuditLoggerConfiguration config, String jenkinsUrl) {
        String typeLabel = AnomalyDetector.getReadableAnomalyType(alert != null ? alert.type : null);
        String severity = (alert != null && alert.severity != null && !alert.severity.trim().isEmpty())
                ? alert.severity.trim().toUpperCase(Locale.ENGLISH)
                : "HIGH";
        String user = (alert != null && alert.user != null && !alert.user.trim().isEmpty())
                ? alert.user.trim()
                : "SYSTEM";
        long timestampMs = (alert != null && alert.timestamp > 0) ? alert.timestamp : System.currentTimeMillis();
        String formattedTime = formatTimestamp(timestampMs, config);
        String details = truncateConcise(alert != null ? alert.details : "", MAX_CONCISE_DETAILS_LENGTH);

        StringBuilder body = new StringBuilder();
        appendCustomMessage(body, resolveCustomMessage(config));
        body.append("Alert: ").append(typeLabel).append(" (").append(severity).append(")\n");
        body.append("User: ").append(user).append(" | Time: ").append(formattedTime).append("\n");
        if (!details.isEmpty()) {
            body.append("Details: ").append(details).append("\n");
        }
        appendAuditLogsLine(body, jenkinsUrl);
        appendSignature(body, resolveSignature(config));
        return body.toString();
    }

    public static String buildAuditLogSubject(AuditLogEntry entry, AuditLoggerConfiguration config) {
        String severity = (entry != null && entry.getSeverity() != null && !entry.getSeverity().trim().isEmpty())
                ? entry.getSeverity().trim().toUpperCase(Locale.ENGLISH)
                : "CRITICAL";
        String action = (entry != null && entry.getAction() != null && !entry.getAction().trim().isEmpty())
                ? entry.getAction().trim()
                : "AUDIT_EVENT";
        String user = (entry != null && entry.getUsername() != null) ? entry.getUsername().trim() : "";

        StringBuilder base = new StringBuilder();
        base.append(severity).append(": ").append(action);
        if (!user.isEmpty()) {
            base.append(" - ").append(user);
        }
        String identifier = config != null ? config.getEmailEnvironmentIdentifier() : "";
        return formatSubject(identifier, base.toString());
    }

    public static String buildAuditLogBody(AuditLogEntry entry,
                                           AuditLoggerConfiguration config,
                                           long timestampMs,
                                           String jenkinsUrl) {
        String severity = (entry != null && entry.getSeverity() != null && !entry.getSeverity().trim().isEmpty())
                ? entry.getSeverity().trim().toUpperCase(Locale.ENGLISH)
                : "CRITICAL";
        String action = (entry != null && entry.getAction() != null && !entry.getAction().trim().isEmpty())
                ? entry.getAction().trim()
                : "AUDIT_EVENT";
        String user = (entry != null && entry.getUsername() != null && !entry.getUsername().trim().isEmpty())
                ? entry.getUsername().trim()
                : "SYSTEM";
        String target = (entry != null && entry.getTarget() != null) ? entry.getTarget().trim() : "";
        String details = truncateConcise(entry != null ? entry.getDetails() : "", MAX_CONCISE_DETAILS_LENGTH);
        String formattedTime = formatTimestamp(timestampMs, config);

        StringBuilder body = new StringBuilder();
        appendCustomMessage(body, resolveCustomMessage(config));
        body.append("Alert: ").append(severity).append(" Audit Event (").append(action).append(")\n");
        body.append("User: ").append(user);
        if (!target.isEmpty()) {
            body.append(" | Target: ").append(target);
        }
        body.append(" | Time: ").append(formattedTime).append("\n");
        if (!details.isEmpty()) {
            body.append("Details: ").append(details).append("\n");
        }
        appendAuditLogsLine(body, jenkinsUrl);
        appendSignature(body, resolveSignature(config));
        return body.toString();
    }

    public static String buildTestEmailSubject(String identifier) {
        return formatSubject(identifier, "CRITICAL: Brute Force Login Attempts - example-user (Test Alert)");
    }

    public static String buildTestEmailBody(String identifier, String signature) {
        return buildTestEmailBody(identifier, "", signature, null, getJenkinsRootUrl());
    }

    public static String buildTestEmailBody(String identifier, String customMessage, String signature) {
        return buildTestEmailBody(identifier, customMessage, signature, null, getJenkinsRootUrl());
    }

    static String buildTestEmailBody(String identifier,
                                     String customMessage,
                                     String signature,
                                     AuditLoggerConfiguration config,
                                     String jenkinsUrl) {
        StringBuilder body = new StringBuilder();
        if (customMessage != null && !customMessage.trim().isEmpty()) {
            appendCustomMessage(body, customMessage);
        } else {
            body.append("Your custom message goes here.\n\n");
        }

        String formattedTime = formatTimestamp(System.currentTimeMillis(), config);
        body.append("Alert: Brute Force Login Attempts (CRITICAL)\n");
        body.append("User: example-user | Time: ").append(formattedTime).append("\n");
        body.append("Details: 5 failed login attempts detected within 15 minutes from 203.0.113.10 (sample test alert).\n");
        appendAuditLogsLine(body, jenkinsUrl);

        if (signature != null && !signature.trim().isEmpty()) {
            appendSignature(body, signature);
        } else {
            appendSignature(body, "Your signature goes here.");
        }
        return body.toString();
    }

    public static String formatSubject(String identifier, String baseSubject) {
        String cleanId = sanitizeHeaderSegment(identifier);
        String effectiveLabel = cleanId.isEmpty() ? DEFAULT_EMAIL_SUBJECT_LABEL : cleanId;
        String cleanBase = sanitizeHeaderSegment(baseSubject);
        if (cleanBase.isEmpty()) {
            cleanBase = "Security Alert";
        }
        return "[" + effectiveLabel + "] " + cleanBase;
    }

    public static String formatTimestamp(long timestampMs, AuditLoggerConfiguration config) {
        try {
            ZoneId zoneId = (config != null && config.getDisplayTimeZone() != null)
                    ? config.getDisplayTimeZone()
                    : ZoneId.of("UTC");
            DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z")
                    .withZone(zoneId);
            return formatter.format(Instant.ofEpochMilli(timestampMs));
        } catch (Exception e) {
            return new Date(timestampMs).toString();
        }
    }

    MimeMessage buildMimeMessage(Mailer.DescriptorImpl mailerDescriptor,
                                 String emailAddresses,
                                 String subject,
                                 String emailBody) throws MessagingException {
        MimeMessage msg = new MimeMessage(mailerDescriptor.createSession());
        msg.setSentDate(new Date());
        msg.setSubject(sanitizeHeaderSegment(subject), StandardCharsets.UTF_8.name());
        msg.setText(emailBody != null ? emailBody : "", StandardCharsets.UTF_8.name());

        String adminAddress = mailerDescriptor.getAdminAddress();
        if (adminAddress != null && !adminAddress.trim().isEmpty()) {
            try {
                msg.setFrom(new InternetAddress(adminAddress));
            } catch (MessagingException ignored) {
                msg.setFrom(new InternetAddress("auditflow@localhost"));
            }
        } else {
            msg.setFrom(new InternetAddress("auditflow@localhost"));
        }

        for (String to : emailAddresses.split(",")) {
            String trimmed = to.trim();
            if (!trimmed.isEmpty()) {
                msg.addRecipient(Message.RecipientType.TO, new InternetAddress(trimmed));
            }
        }
        return msg;
    }

    public synchronized void shutdown() {
        if (executor != null && !executor.isShutdown()) {
            executor.shutdown();
            try {
                if (!executor.awaitTermination(3, TimeUnit.SECONDS)) {
                    executor.shutdownNow();
                }
            } catch (InterruptedException e) {
                executor.shutdownNow();
                Thread.currentThread().interrupt();
            }
        }
    }

    private static boolean hasConfiguredSmtpHost(Mailer.DescriptorImpl mailerDescriptor) {
        if (mailerDescriptor != null) {
            String smtpHost = mailerDescriptor.getSmtpHost();
            if (smtpHost != null && !smtpHost.trim().isEmpty()) {
                return true;
            }
        }
        String smtpProp = System.getProperty("mail.smtp.host");
        if (smtpProp != null && !smtpProp.trim().isEmpty()) {
            return true;
        }
        String smtpsProp = System.getProperty("mail.smtps.host");
        return smtpsProp != null && !smtpsProp.trim().isEmpty();
    }

    private static String resolveCustomMessage(AuditLoggerConfiguration config) {
        return config != null ? config.getEmailCustomMessage() : "";
    }

    private static String resolveSignature(AuditLoggerConfiguration config) {
        return config != null ? config.getEmailSignature() : DEFAULT_EMAIL_SIGNATURE;
    }

    private static void appendCustomMessage(StringBuilder body, String customMessage) {
        if (customMessage != null && !customMessage.trim().isEmpty()) {
            String normalized = customMessage.replace("\r\n", "\n").replace("\r", "\n").trim();
            body.append(normalized).append("\n\n");
        }
    }

    private static void appendAuditLogsLine(StringBuilder body, String jenkinsUrl) {
        if (jenkinsUrl != null && !jenkinsUrl.trim().isEmpty()) {
            String trimmed = jenkinsUrl.trim();
            String logsUrl = trimmed.endsWith("/")
                    ? trimmed + "manage/auditflow-logs/"
                    : trimmed + "/manage/auditflow-logs/";
            body.append("Logs: ").append(logsUrl).append("\n");
        }
    }

    private static void appendSignature(StringBuilder body, String signature) {
        if (signature != null && !signature.trim().isEmpty()) {
            String normalized = signature.replace("\r\n", "\n").replace("\r", "\n").trim();
            body.append("\n--\n").append(normalized).append("\n");
        }
    }

    private static String sanitizeHeaderSegment(String value) {
        if (value == null) {
            return "";
        }
        return value.replaceAll("[\\r\\n\\u0000-\\u001F\\u007F]+", " ")
                .replaceAll("\\s{2,}", " ")
                .trim();
    }

    private static String truncateConcise(String value, int maxLength) {
        if (value == null) {
            return "";
        }
        String singleLine = value.replaceAll("[\\r\\n]+", " ").replaceAll("\\s{2,}", " ").trim();
        if (singleLine.length() <= maxLength) {
            return singleLine;
        }
        return singleLine.substring(0, Math.max(0, maxLength - 3)).trim() + "...";
    }

    private static AuditLoggerConfiguration getConfigSafely() {
        Jenkins instance = Jenkins.getInstanceOrNull();
        if (instance == null) {
            return null;
        }
        try {
            return AuditLoggerConfiguration.get();
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Unable to resolve AuditLoggerConfiguration", e);
            return null;
        }
    }

    static String getJenkinsRootUrl() {
        Jenkins instance = Jenkins.getInstanceOrNull();
        if (instance != null) {
            String rootUrl = instance.getRootUrl();
            if (rootUrl != null) {
                return rootUrl;
            }
        }
        return "";
    }
}
