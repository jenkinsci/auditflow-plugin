package io.jenkins.plugins.auditlogger;

import java.io.IOException;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;
import java.util.logging.Logger;

import hudson.init.InitMilestone;
import hudson.init.Initializer;
import hudson.util.RobustReflectionConverter;
import com.thoughtworks.xstream.converters.UnmarshallingContext;
import com.thoughtworks.xstream.converters.reflection.ReflectionProvider;
import com.thoughtworks.xstream.io.HierarchicalStreamReader;
import com.thoughtworks.xstream.io.ReaderWrapper;
import com.thoughtworks.xstream.mapper.Mapper;

import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.verb.GET;

import hudson.BulkChange;
import hudson.Extension;
import hudson.XmlFile;
import hudson.model.Descriptor;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import hudson.util.Secret;
import jenkins.model.GlobalConfiguration;
import jenkins.model.Jenkins;
import net.sf.json.JSONObject;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.verb.POST;
import java.util.Collections;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Global configuration for Jenkins Audit Logger plugin.
 * Manage Jenkins -> Configure System -> Audit Logger
 */
@Extension
public class AuditLoggerConfiguration extends GlobalConfiguration {
    private static final Logger LOGGER = Logger.getLogger(AuditLoggerConfiguration.class.getName());
    private static final AtomicBoolean JENKINS_XSTREAM_FIELDS_REGISTERED = new AtomicBoolean(false);
    private static final AtomicBoolean CONFIG_XSTREAM_FIELDS_REGISTERED = new AtomicBoolean(false);
    private static final Set<String> OMITTED_CONFIG_FIELDS = Set.of(
            "enablePipelineEvents",
            "enableApiEvents",
            "anomalyCredentialChanges",
            "anomalyPluginChanges",
            "anomalyGlobalConfigChanges",
            "anomalyJobConfigChanges",
            "anomalyWatchedJobPatterns",
            "anomalySecurityConfigChanges",
            "anomalyOffHoursAdmin",
            "anomalyBuildFailures",
            "enableFailedLoginDetection",
            "enableProductionJobChangeAlert",
            "enableCredentialUpdateAlert",
            "enablePluginInstallAlert",
            "enableAdminOffHoursAlert",
            "enableAdvancedIndexing",
            "enableMetricsCollection",
            "enableAlertEngine",
            "enableComplianceReports",
            "enableEventCategories",
            "enableTimelineView",
            "enableSensitiveEventsPanel",
            "enableDashboardMetrics",
            "enableAnomalyRow",
            "enablePdfExport"
    );
    private static final Set<String> OMITTED_WEBHOOK_ENDPOINT_FIELDS = Set.of(
            "notifyAuth",
            "notifySecurity",
            "notifyCredentials",
            "notifyJobs",
            "notifyNodes",
            "notifyAnomalies"
    );
    private static final String DEFAULT_DISPLAY_TIME_ZONE = "UTC";
        private static final Set<String> UTC_EQUIVALENT_TIME_ZONES = Set.of(
            "Etc/GMT",
            "Etc/UCT",
            "Etc/UTC",
            "GMT",
            "UCT",
            "UTC",
            "Universal",
            "Zulu");
        private static final Map<String, String> DISPLAY_TIME_ZONE_ALIASES = Map.of(
            "Asia/Kolkata", "India Standard Time",
            "UTC", "Coordinated Universal Time");
        private static final Map<String, String> DISPLAY_TIME_ZONE_SEARCH_ALIASES = Map.of(
            "Asia/Kolkata", "Chennai Kolkata Mumbai New Delhi India Standard Time IST",
            "UTC", "Coordinated Universal Time GMT Zulu");
    private static final List<String> AVAILABLE_DISPLAY_TIME_ZONES = buildAvailableDisplayTimeZoneIds();

    // Event Categories
    private Boolean enableAuthenticationEvents = true;
    private Boolean enableBuildEvents = true;
    private Boolean enableJobConfigEvents = true;
    private Boolean enableCredentialEvents = true;
    private Boolean enablePluginEvents = true;
    private Boolean enableSystemConfigEvents = true;
    private Boolean enableNodeEvents = true;

    // Risk Detection Thresholds (failed login detection + Insights panel thresholds)
    private Boolean anomalyFailedLogins = false;
    private int anomalyFailedLoginsThreshold = 5;
    private int anomalyFailedLoginsWindowMinutes = 15;

    private int anomalyCredentialChangesThreshold = 3;

    private int anomalyPluginChangesThreshold = 3;

    private int anomalyGlobalConfigChangesThreshold = 5;

    private int anomalyJobConfigChangesThreshold = 1;

    private int anomalySecurityConfigChangesThreshold = 1;

    private int anomalyBuildFailuresThreshold = 5;

    // Phase 2 — Expanded Security Anomaly Detection
    private boolean anomalyUnusualIp = false;
    private int anomalyUnusualIpWindowMinutes = 60;

    private boolean anomalyMultiIpLogin = false;
    private int anomalyMultiIpLoginThreshold = 2;
    private int anomalyMultiIpLoginWindowMinutes = 15;

    private boolean anomalySuspiciousAuth = false;

    private boolean anomalyAdminPrivilegeChanges = false;

    private boolean anomalyUserLifecycle = false;
    private int anomalyUserLifecycleThreshold = 1;
    private int anomalyUserLifecycleWindowMinutes = 15;

    // Legacy threshold aliases retained for XStream backward compatibility
    private int failedLoginThreshold = 5;
    private int failedLoginTimeWindowMinutes = 15;

    // Log Retention
    private int logRetentionDays = 90;
    private int maxLogFileSizeMB = 50;
    private Boolean enableLogRotation = true;
    /** Tracks one-time recovery from historical builds where omitting the UI checkbox persisted false. */
    private Boolean logRotationControlRestored;
    private transient boolean logRotationRecoveredOnLoad;

    // Startup
    private int startupGracePeriodSeconds = 120;

    // Optimization
    private Boolean enableAnomalyDetection = true;
    private int batchWriteSize = 100;
    private int batchFlushIntervalSeconds = 5;

    // Privacy
    private Boolean maskTokens = true;
    private Boolean maskEmailAddresses = false;
    private Boolean maskCreditCards = true;

    // Alerts
    private Boolean enableEmailAlerts = false;
    private String alertEmailAddresses = "";
    private String emailEnvironmentIdentifier = EmailDispatcher.DEFAULT_EMAIL_SUBJECT_LABEL;
    private String emailCustomMessage = "";
    private String emailSignature = EmailDispatcher.DEFAULT_EMAIL_SIGNATURE;
    private Boolean enableCriticalEmailAlerts = false;
    private String emailAlertFilter = "";
    private Boolean enableWebhookAlerts = false;
    private String webhookUrl = "";
    private Boolean enableMultiWebhook = false;
    private List<WebhookEndpoint> webhookEndpoints = new CopyOnWriteArrayList<>();

    // UI
    private boolean enableRiskLevels = true;
    private Boolean enableAnomalyBanner = true;
    private Boolean enableDashboardStats = true;
    private String displayTimeZoneId = canonicalizeTimeZoneId(ZoneId.systemDefault().getId());
    private Boolean showMetricTotal = true;
    private Boolean showMetricLogins = true;
    private Boolean showMetricFailedLogins = true;
    private Boolean showMetricBuilds = true;
    private Boolean showMetricJobs = true;
    private Boolean showMetricConfig = true;

    // Export
    private Boolean enableCsvExport = true;
    private Boolean enableJsonExport = true;

    // REST API
    private Boolean enableAuditApi = true;

    
    protected Object readResolve() {
        if (enableAuthenticationEvents == null) enableAuthenticationEvents = true;
        if (enableBuildEvents == null) enableBuildEvents = true;
        if (enableJobConfigEvents == null) enableJobConfigEvents = true;
        if (enableCredentialEvents == null) enableCredentialEvents = true;
        if (enablePluginEvents == null) enablePluginEvents = true;
        if (enableSystemConfigEvents == null) enableSystemConfigEvents = true;
        if (enableNodeEvents == null) enableNodeEvents = true;
        if (anomalyFailedLogins == null) anomalyFailedLogins = false;
        if (enableAnomalyDetection == null) enableAnomalyDetection = true;
        if (enableAnomalyBanner == null) enableAnomalyBanner = true;
        if (logRotationControlRestored == null) {
            if (Boolean.FALSE.equals(enableLogRotation)) {
                enableLogRotation = true;
                logRotationRecoveredOnLoad = true;
            }
            logRotationControlRestored = true;
        }
        if (enableLogRotation == null) enableLogRotation = true;
        if (maskTokens == null) maskTokens = true;
        if (maskEmailAddresses == null) maskEmailAddresses = false;
        if (maskCreditCards == null) maskCreditCards = true;
        if (enableEmailAlerts == null) enableEmailAlerts = false;
        emailEnvironmentIdentifier = normalizeEmailSubjectLabel(emailEnvironmentIdentifier);
        if (emailCustomMessage == null) emailCustomMessage = "";
        if (emailSignature == null) emailSignature = EmailDispatcher.DEFAULT_EMAIL_SIGNATURE;
        if (enableCriticalEmailAlerts == null) enableCriticalEmailAlerts = false;
        if (emailAlertFilter == null) emailAlertFilter = "";
        if (enableWebhookAlerts == null) enableWebhookAlerts = false;
        if (enableMultiWebhook == null) enableMultiWebhook = true;
        if (webhookEndpoints == null) webhookEndpoints = new CopyOnWriteArrayList<>();
        if (webhookEndpoints.isEmpty() && webhookUrl != null && !webhookUrl.trim().isEmpty()) {
            WebhookEndpoint defaultEp = new WebhookEndpoint("Default Webhook", Secret.fromString(webhookUrl.trim()));
            defaultEp.setScope(WebhookEndpoint.SCOPE_ALL);
            defaultEp.setMinSeverity("HIGH");
            webhookEndpoints.add(defaultEp);
        }
        if (enableDashboardStats == null) enableDashboardStats = true;
        if (showMetricTotal == null) showMetricTotal = true;
        if (showMetricLogins == null) showMetricLogins = true;
        if (showMetricFailedLogins == null) showMetricFailedLogins = true;
        if (showMetricBuilds == null) showMetricBuilds = true;
        if (showMetricJobs == null) showMetricJobs = true;
        if (showMetricConfig == null) showMetricConfig = true;
        if (enableCsvExport == null) enableCsvExport = true;
        if (enableJsonExport == null) enableJsonExport = true;
        if (enableAuditApi == null) enableAuditApi = true;
        return this;
    }

    @Initializer(before = InitMilestone.EXTENSIONS_AUGMENTED)
    public static void registerLegacyOmittedFields() {
        registerLegacyOmittedFieldsOnJenkinsXStream();
    }

    private static void registerLegacyOmittedFieldsOnJenkinsXStream() {
        if (!JENKINS_XSTREAM_FIELDS_REGISTERED.compareAndSet(false, true)) {
            return;
        }
        try {
            omitLegacyFieldsOn(Jenkins.XSTREAM2);
        } catch (RuntimeException | LinkageError e) {
            JENKINS_XSTREAM_FIELDS_REGISTERED.set(false);
            LOGGER.log(Level.FINE, "Skipping Jenkins.XSTREAM2 omitField registration: " + e.getMessage());
        }
    }

    private static void registerLegacyOmittedFieldsOnConfigXStream(com.thoughtworks.xstream.XStream xstream) {
        if (xstream == null || !CONFIG_XSTREAM_FIELDS_REGISTERED.compareAndSet(false, true)) {
            return;
        }
        try {
            omitLegacyFieldsOn(xstream);
        } catch (RuntimeException | LinkageError e) {
            CONFIG_XSTREAM_FIELDS_REGISTERED.set(false);
            LOGGER.log(Level.FINE, "Skipping config XmlFile omitField registration: " + e.getMessage());
        }
    }

    private static void omitLegacyFieldsOn(com.thoughtworks.xstream.XStream xstream) {
        for (String field : OMITTED_CONFIG_FIELDS) {
            xstream.omitField(AuditLoggerConfiguration.class, field);
        }
        for (String field : OMITTED_WEBHOOK_ENDPOINT_FIELDS) {
            xstream.omitField(WebhookEndpoint.class, field);
        }
        xstream.registerConverter(new LegacyFieldIgnoringConverter(
                xstream.getMapper(),
                xstream.getReflectionProvider(),
                AuditLoggerConfiguration.class,
                OMITTED_CONFIG_FIELDS), com.thoughtworks.xstream.XStream.PRIORITY_NORMAL);
        xstream.registerConverter(new LegacyFieldIgnoringConverter(
                xstream.getMapper(),
                xstream.getReflectionProvider(),
                WebhookEndpoint.class,
                OMITTED_WEBHOOK_ENDPOINT_FIELDS), com.thoughtworks.xstream.XStream.PRIORITY_NORMAL);
    }

    private static final class LegacyFieldIgnoringConverter extends RobustReflectionConverter {
        private final Class<?> targetType;
        private final Set<String> omittedFields;

        LegacyFieldIgnoringConverter(Mapper mapper,
                                     ReflectionProvider reflectionProvider,
                                     Class<?> targetType,
                                     Set<String> omittedFields) {
            super(mapper, reflectionProvider);
            this.targetType = targetType;
            this.omittedFields = omittedFields;
        }

        @Override
        public boolean canConvert(Class type) {
            return targetType == type;
        }

        @Override
        public Object doUnmarshal(Object result,
                                  HierarchicalStreamReader reader,
                                  UnmarshallingContext context) {
            return super.doUnmarshal(result, new OmittedChildSkippingReader(reader, omittedFields), context);
        }
    }

    private static final class OmittedChildSkippingReader extends ReaderWrapper {
        private final Set<String> omittedFields;
        private int depth = 0;
        private boolean peekedAtValidChild = false;

        OmittedChildSkippingReader(HierarchicalStreamReader reader, Set<String> omittedFields) {
            super(reader);
            this.omittedFields = omittedFields;
        }

        @Override
        public boolean hasMoreChildren() {
            if (depth > 0) {
                return super.hasMoreChildren();
            }
            if (peekedAtValidChild) {
                return true;
            }
            while (super.hasMoreChildren()) {
                super.moveDown();
                if (!omittedFields.contains(super.getNodeName())) {
                    peekedAtValidChild = true;
                    return true;
                }
                skipSubtree();
                super.moveUp();
            }
            return false;
        }

        @Override
        public void moveDown() {
            depth++;
            if (depth == 1 && peekedAtValidChild) {
                peekedAtValidChild = false;
                return;
            }
            super.moveDown();
        }

        @Override
        public void moveUp() {
            super.moveUp();
            depth--;
        }

        @Override
        public String peekNextChild() {
            if (depth > 0) {
                return super.peekNextChild();
            }
            return hasMoreChildren() ? wrapped.getNodeName() : null;
        }

        private void skipSubtree() {
            while (wrapped.hasMoreChildren()) {
                wrapped.moveDown();
                skipSubtree();
                wrapped.moveUp();
            }
        }
    }

    @Override
    public synchronized void load() {
        registerLegacyOmittedFieldsOnJenkinsXStream();
        try {
            XmlFile configFile = getConfigFile();
            if (configFile != null) {
                registerLegacyOmittedFieldsOnConfigXStream(configFile.getXStream());
            }
        } catch (IllegalStateException ignored) {
            // Jenkins instance unavailable during standalone unit invocation
        }
        super.load();
    }

    public AuditLoggerConfiguration() {
        load();
        readResolve();
        displayTimeZoneId = sanitizeTimeZoneId(displayTimeZoneId);
    }

    public static AuditLoggerConfiguration get() {
        jenkins.model.Jenkins j = jenkins.model.Jenkins.getInstanceOrNull();
        if (j == null) {
            return null;
        }
        try {
            return hudson.ExtensionList.lookupSingleton(AuditLoggerConfiguration.class);
        } catch (Throwable t) {
            return null;
        }
    }

    @Override
    public boolean configure(StaplerRequest2 req, JSONObject json) throws Descriptor.FormException {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        try (BulkChange bulkChange = new BulkChange(this)) {
            applyJsonConfiguration(req, json);
            StartupPhaseManager.setGracePeriodSeconds(startupGracePeriodSeconds);
            bulkChange.commit();

            try {
                AuditLogStorage storage = AuditLogStorage.getInstance();
                if (storage != null && storage.getAnomalyDetector() != null) {
                    storage.getAnomalyDetector().dismissAlertsForDisabledRules(this);
                }
            } catch (Exception ignored) {}

            return true;
        } catch (IOException e) {
            LOGGER.warning("Failed to save AuditFlow configuration: " + e.getMessage());
            return false;
        }
    }

    private void applyJsonConfiguration(StaplerRequest2 req, JSONObject json) {
        if (json == null) {
            return;
        }

        // ── Event category toggles ──
        // NOTE: Do NOT use json.has() for checkboxes — Jenkins f:checkbox omits
        // the key entirely when unchecked, so json.has() returns false and the
        // setter is never called.  optBoolean() already returns false for
        // missing keys, which is the correct "unchecked" value.
        setEnableAuthenticationEvents(json.optBoolean("enableAuthenticationEvents", false));
        setEnableBuildEvents(json.optBoolean("enableBuildEvents", false));
        setEnableJobConfigEvents(json.optBoolean("enableJobConfigEvents", false));
        setEnableCredentialEvents(json.optBoolean("enableCredentialEvents", false));
        setEnablePluginEvents(json.optBoolean("enablePluginEvents", false));
        setEnableSystemConfigEvents(json.optBoolean("enableSystemConfigEvents", false));
        setEnableNodeEvents(json.optBoolean("enableNodeEvents", false));
        // ── Security Anomaly Detection Master Block ──
        JSONObject anomalyDetectionBlock = getOptionalBlock(json, "enableAnomalyDetection");
        setEnableAnomalyDetection(isOptionalBlockEnabled(json, "enableAnomalyDetection"));
        JSONObject anomalyConfig = anomalyDetectionBlock != null ? anomalyDetectionBlock : json;

        JSONObject failedLoginBlock = getOptionalBlock(anomalyConfig, "anomalyFailedLogins");
        setAnomalyFailedLogins(isOptionalBlockEnabled(anomalyConfig, "anomalyFailedLogins"));
        JSONObject failedLoginConfig = failedLoginBlock != null ? failedLoginBlock : anomalyConfig;
        if (failedLoginConfig.has("anomalyFailedLoginsThreshold")) {
            setAnomalyFailedLoginsThreshold(failedLoginConfig.optInt("anomalyFailedLoginsThreshold", anomalyFailedLoginsThreshold));
        }
        if (failedLoginConfig.has("anomalyFailedLoginsWindowMinutes")) {
            setAnomalyFailedLoginsWindowMinutes(failedLoginConfig.optInt("anomalyFailedLoginsWindowMinutes", anomalyFailedLoginsWindowMinutes));
        }

        // Phase 2 Anomaly Detection Blocks
        JSONObject unusualIpBlock = getOptionalBlock(anomalyConfig, "anomalyUnusualIp");
        setAnomalyUnusualIp(isOptionalBlockEnabled(anomalyConfig, "anomalyUnusualIp"));
        JSONObject unusualIpConfig = unusualIpBlock != null ? unusualIpBlock : anomalyConfig;
        if (unusualIpConfig.has("anomalyUnusualIpWindowMinutes")) {
            setAnomalyUnusualIpWindowMinutes(unusualIpConfig.optInt("anomalyUnusualIpWindowMinutes", anomalyUnusualIpWindowMinutes));
        }

        JSONObject multiIpBlock = getOptionalBlock(anomalyConfig, "anomalyMultiIpLogin");
        setAnomalyMultiIpLogin(isOptionalBlockEnabled(anomalyConfig, "anomalyMultiIpLogin"));
        JSONObject multiIpConfig = multiIpBlock != null ? multiIpBlock : anomalyConfig;
        if (multiIpConfig.has("anomalyMultiIpLoginThreshold")) {
            setAnomalyMultiIpLoginThreshold(multiIpConfig.optInt("anomalyMultiIpLoginThreshold", anomalyMultiIpLoginThreshold));
        }
        if (multiIpConfig.has("anomalyMultiIpLoginWindowMinutes")) {
            setAnomalyMultiIpLoginWindowMinutes(multiIpConfig.optInt("anomalyMultiIpLoginWindowMinutes", anomalyMultiIpLoginWindowMinutes));
        }

        setAnomalySuspiciousAuth(anomalyConfig.optBoolean("anomalySuspiciousAuth", false));
        setAnomalyAdminPrivilegeChanges(anomalyConfig.optBoolean("anomalyAdminPrivilegeChanges", false));

        JSONObject userLifecycleBlock = getOptionalBlock(anomalyConfig, "anomalyUserLifecycle");
        setAnomalyUserLifecycle(isOptionalBlockEnabled(anomalyConfig, "anomalyUserLifecycle"));
        JSONObject userLifecycleConfig = userLifecycleBlock != null ? userLifecycleBlock : anomalyConfig;
        if (userLifecycleConfig.has("anomalyUserLifecycleThreshold")) {
            setAnomalyUserLifecycleThreshold(userLifecycleConfig.optInt("anomalyUserLifecycleThreshold", anomalyUserLifecycleThreshold));
        }
        if (userLifecycleConfig.has("anomalyUserLifecycleWindowMinutes")) {
            setAnomalyUserLifecycleWindowMinutes(userLifecycleConfig.optInt("anomalyUserLifecycleWindowMinutes", anomalyUserLifecycleWindowMinutes));
        }
        setEnableAnomalyBanner(anomalyConfig.optBoolean("enableAnomalyBanner", json.optBoolean("enableAnomalyBanner", false)));

        JSONObject dashboardStatsBlock = getOptionalBlock(json, "enableDashboardStats");
        if (json.has("enableDashboardStats")) {
            setEnableDashboardStats(isOptionalBlockEnabled(json, "enableDashboardStats"));
        }
        if (json.has("enableRiskLevels")) {
            setEnableRiskLevels(json.optBoolean("enableRiskLevels", enableRiskLevels));
        }
        if (json.has("displayTimeZoneId")) setDisplayTimeZoneId(json.optString("displayTimeZoneId", displayTimeZoneId));
        JSONObject dashboardStatsConfig = dashboardStatsBlock != null ? dashboardStatsBlock : json;
        if (dashboardStatsConfig.has("showMetricTotal")) {
            setShowMetricTotal(dashboardStatsConfig.optBoolean("showMetricTotal", showMetricTotal));
        }
        if (dashboardStatsConfig.has("showMetricLogins")) {
            setShowMetricLogins(dashboardStatsConfig.optBoolean("showMetricLogins", showMetricLogins));
        }
        if (dashboardStatsConfig.has("showMetricFailedLogins")) {
            setShowMetricFailedLogins(dashboardStatsConfig.optBoolean("showMetricFailedLogins", showMetricFailedLogins));
        }
        if (dashboardStatsConfig.has("showMetricBuilds")) {
            setShowMetricBuilds(dashboardStatsConfig.optBoolean("showMetricBuilds", showMetricBuilds));
        }
        if (dashboardStatsConfig.has("showMetricJobs")) {
            setShowMetricJobs(dashboardStatsConfig.optBoolean("showMetricJobs", showMetricJobs));
        }
        if (dashboardStatsConfig.has("showMetricConfig")) {
            setShowMetricConfig(dashboardStatsConfig.optBoolean("showMetricConfig", showMetricConfig));
        }

        // ── Export toggles ──
        setEnableCsvExport(json.optBoolean("enableCsvExport", false));
        setEnableJsonExport(json.optBoolean("enableJsonExport", false));
        if (json.has("enableAuditApi")) {
            setEnableAuditApi(json.optBoolean("enableAuditApi", enableAuditApi));
        }

        // ── Advanced (non-boolean fields keep json.has() guard) ──
        if (json.has("logRetentionDays")) setLogRetentionDays(json.optInt("logRetentionDays", logRetentionDays));
        if (json.has("maxLogFileSizeMB")) setMaxLogFileSizeMB(json.optInt("maxLogFileSizeMB", maxLogFileSizeMB));
        if (json.has("enableLogRotation")) {
            setEnableLogRotation(json.optBoolean("enableLogRotation", true));
        } else if (req != null || json.has("logRetentionDays") || json.has("maxLogFileSizeMB")) {
            // Checkbox omitted during a full Log Retention form submission means unchecked
            setEnableLogRotation(false);
        } else {
            setEnableLogRotation(enableLogRotation != null ? enableLogRotation : true);
        }
        if (json.has("startupGracePeriodSeconds")) setStartupGracePeriodSeconds(json.optInt("startupGracePeriodSeconds", startupGracePeriodSeconds));
        if (json.has("batchWriteSize")) setBatchWriteSize(json.optInt("batchWriteSize", batchWriteSize));
        if (json.has("batchFlushIntervalSeconds")) setBatchFlushIntervalSeconds(json.optInt("batchFlushIntervalSeconds", batchFlushIntervalSeconds));

        // ── Privacy toggles ──
        setMaskTokens(json.optBoolean("maskTokens", false));
        if (json.has("maskEmailAddresses")) {
            setMaskEmailAddresses(json.optBoolean("maskEmailAddresses", false));
        }
        setMaskCreditCards(json.optBoolean("maskCreditCards", false));

        // ── Notification toggles (support both inside anomalyConfig and root json) ──
        JSONObject emailAlertsBlock = getOptionalBlock(anomalyConfig, "enableEmailAlerts");
        if (emailAlertsBlock == null) {
            emailAlertsBlock = getOptionalBlock(json, "enableEmailAlerts");
        }
        setEnableEmailAlerts(isOptionalBlockEnabled(anomalyConfig, "enableEmailAlerts") || isOptionalBlockEnabled(json, "enableEmailAlerts"));
        JSONObject emailAlertsConfig = emailAlertsBlock != null ? emailAlertsBlock
                : (anomalyConfig.has("alertEmailAddresses")
                        || anomalyConfig.has("emailEnvironmentIdentifier")
                        || anomalyConfig.has("emailCustomMessage")
                        || anomalyConfig.has("emailSignature")
                        || anomalyConfig.has("enableCriticalEmailAlerts")
                        || anomalyConfig.has("emailAlertFilter")
                        ? anomalyConfig : json);
        if (emailAlertsConfig.has("alertEmailAddresses")) {
            setAlertEmailAddresses(emailAlertsConfig.optString("alertEmailAddresses", alertEmailAddresses));
        }
        if (emailAlertsConfig.has("emailEnvironmentIdentifier")) {
            setEmailEnvironmentIdentifier(emailAlertsConfig.optString("emailEnvironmentIdentifier", emailEnvironmentIdentifier));
        }
        if (emailAlertsConfig.has("emailCustomMessage")) {
            setEmailCustomMessage(emailAlertsConfig.optString("emailCustomMessage", ""));
        }
        if (emailAlertsConfig.has("emailSignature")) {
            setEmailSignature(emailAlertsConfig.optString("emailSignature", ""));
        }
        if (emailAlertsBlock != null) {
            setEnableCriticalEmailAlerts(emailAlertsConfig.optBoolean("enableCriticalEmailAlerts", false));
        } else if (emailAlertsConfig.has("enableCriticalEmailAlerts")) {
            setEnableCriticalEmailAlerts(emailAlertsConfig.optBoolean("enableCriticalEmailAlerts", false));
        }
        if (emailAlertsConfig.has("emailAlertFilter")) {
            setEmailAlertFilter(emailAlertsConfig.optString("emailAlertFilter", emailAlertFilter));
        }

        JSONObject webhookAlertsBlock = getOptionalBlock(anomalyConfig, "enableWebhookAlerts");
        if (webhookAlertsBlock == null) {
            webhookAlertsBlock = getOptionalBlock(json, "enableWebhookAlerts");
        }
        setEnableWebhookAlerts(isOptionalBlockEnabled(anomalyConfig, "enableWebhookAlerts") || isOptionalBlockEnabled(json, "enableWebhookAlerts"));
        JSONObject webhookAlertsConfig = webhookAlertsBlock != null ? webhookAlertsBlock : (anomalyConfig.has("webhookUrl") ? anomalyConfig : json);
        if (webhookAlertsConfig.has("webhookUrl")) setWebhookUrl(webhookAlertsConfig.optString("webhookUrl", webhookUrl));

        JSONObject multiWebhookBlock = getOptionalBlock(webhookAlertsConfig, "enableMultiWebhook");
        if (multiWebhookBlock == null) {
            multiWebhookBlock = getOptionalBlock(json, "enableMultiWebhook");
        }
        setEnableMultiWebhook(isOptionalBlockEnabled(webhookAlertsConfig, "enableMultiWebhook") || isOptionalBlockEnabled(json, "enableMultiWebhook") || isEnableWebhookAlerts());

        JSONObject multiConfig = multiWebhookBlock != null ? multiWebhookBlock : webhookAlertsConfig;
        Object endpointsRaw = null;
        if (multiConfig.has("webhookEndpoints")) {
            endpointsRaw = multiConfig.get("webhookEndpoints");
        } else if (webhookAlertsConfig.has("webhookEndpoints")) {
            endpointsRaw = webhookAlertsConfig.get("webhookEndpoints");
        } else if (json.has("webhookEndpoints")) {
            endpointsRaw = json.get("webhookEndpoints");
        }

        if (endpointsRaw != null) {
            if (req != null) {
                try {
                    List<WebhookEndpoint> eps = req.bindJSONToList(WebhookEndpoint.class, endpointsRaw);
                    setWebhookEndpoints(eps);
                } catch (Exception e) {
                    parseEndpointsFromJson(endpointsRaw);
                }
            } else {
                parseEndpointsFromJson(endpointsRaw);
            }
        } else if (webhookAlertsBlock != null || json.has("enableWebhookAlerts")) {
            // When all destinations are removed in the UI, Stapler omits webhookEndpoints entirely from JSON.
            // Explicitly clear the endpoints list to avoid retaining deleted destinations in memory.
            setWebhookEndpoints(Collections.emptyList());
        }

        // If webhook alerts was enabled, but all destination endpoints are empty and no legacy webhookUrl exists,
        // automatically disable webhook alerts and multi-webhook mode so empty configuration is not persisted.
        boolean hasValidEndpoints = this.webhookEndpoints != null && !this.webhookEndpoints.isEmpty();
        boolean hasLegacyUrl = this.webhookUrl != null && !this.webhookUrl.trim().isEmpty();
        if (!hasValidEndpoints && !hasLegacyUrl) {
            this.enableWebhookAlerts = false;
            this.enableMultiWebhook = false;
        } else if (!this.enableWebhookAlerts) {
            this.enableMultiWebhook = false;
        } else {
            this.enableMultiWebhook = hasValidEndpoints;
        }
    }

    private void parseEndpointsFromJson(Object raw) {
        List<WebhookEndpoint> list = new CopyOnWriteArrayList<>();
        if (raw instanceof net.sf.json.JSONArray) {
            net.sf.json.JSONArray arr = (net.sf.json.JSONArray) raw;
            for (int i = 0; i < arr.size(); i++) {
                Object item = arr.get(i);
                if (item instanceof JSONObject) {
                    WebhookEndpoint ep = parseEndpointObject((JSONObject) item);
                    if (ep != null) list.add(ep);
                }
            }
        } else if (raw instanceof JSONObject) {
            WebhookEndpoint ep = parseEndpointObject((JSONObject) raw);
            if (ep != null) list.add(ep);
        }
        setWebhookEndpoints(list);
    }

    private WebhookEndpoint parseEndpointObject(JSONObject obj) {
        if (obj == null) return null;
        String name = obj.optString("name", "");
        String url = obj.optString("webhookUrl", "");
        if (url == null || url.trim().isEmpty()) {
            return null;
        }
        WebhookEndpoint ep = new WebhookEndpoint(name, Secret.fromString(url));
        if (obj.has("id")) ep.setId(obj.optString("id", ""));
        if (obj.has("channel")) ep.setChannel(obj.optString("channel", ""));
        if (obj.has("enabled")) ep.setEnabled(obj.optBoolean("enabled", true));
        if (obj.has("scope")) ep.setScope(obj.optString("scope", WebhookEndpoint.SCOPE_ALL));
        if (obj.has("minSeverity")) ep.setMinSeverity(obj.optString("minSeverity", "HIGH"));
        if (obj.has("actionFilter")) ep.setActionFilter(obj.optString("actionFilter", ""));
        return ep;
    }

    private static JSONObject getOptionalBlock(JSONObject json, String key) {
        Object value = json.opt(key);
        return value instanceof JSONObject ? (JSONObject) value : null;
    }

    private static boolean isOptionalBlockEnabled(JSONObject json, String key) {
        return getOptionalBlock(json, key) != null || json.optBoolean(key, false);
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static List<String> buildAvailableDisplayTimeZoneIds() {
        String systemTimeZoneId = canonicalizeTimeZoneId(ZoneId.systemDefault().getId());
        Set<String> availableTimeZones = new TreeSet<>();
        for (String zoneId : ZoneId.getAvailableZoneIds()) {
            availableTimeZones.add(canonicalizeTimeZoneId(zoneId));
        }
        availableTimeZones.remove(systemTimeZoneId);
        availableTimeZones.remove(DEFAULT_DISPLAY_TIME_ZONE);

        Set<String> orderedTimeZones = new LinkedHashSet<>();
        orderedTimeZones.add(systemTimeZoneId);
        if (!DEFAULT_DISPLAY_TIME_ZONE.equals(systemTimeZoneId)) {
            orderedTimeZones.add(DEFAULT_DISPLAY_TIME_ZONE);
        }
        orderedTimeZones.addAll(availableTimeZones);
        return List.copyOf(orderedTimeZones);
    }

    static String canonicalizeTimeZoneId(String value) {
        if (value == null || value.trim().isEmpty()) {
            return DEFAULT_DISPLAY_TIME_ZONE;
        }

        String candidate = value.trim();
        if (UTC_EQUIVALENT_TIME_ZONES.contains(candidate)) {
            return DEFAULT_DISPLAY_TIME_ZONE;
        }

        return ZoneId.of(candidate).getId();
    }

    private static String sanitizeTimeZoneId(String value) {
        if (value == null || value.trim().isEmpty()) {
            return DEFAULT_DISPLAY_TIME_ZONE;
        }

        try {
            String normalized = canonicalizeTimeZoneId(value);
            return AVAILABLE_DISPLAY_TIME_ZONES.contains(normalized)
                    ? normalized
                    : DEFAULT_DISPLAY_TIME_ZONE;
        } catch (DateTimeException ignored) {
            return DEFAULT_DISPLAY_TIME_ZONE;
        }
    }

    @DataBoundSetter
    public void setEnableAuthenticationEvents(boolean enableAuthenticationEvents) {
        this.enableAuthenticationEvents = enableAuthenticationEvents;
    }


    @DataBoundSetter
    public void setEnableBuildEvents(boolean enableBuildEvents) {
        this.enableBuildEvents = enableBuildEvents;
    }


    @DataBoundSetter
    public void setEnableJobConfigEvents(boolean enableJobConfigEvents) {
        this.enableJobConfigEvents = enableJobConfigEvents;
    }


    @DataBoundSetter
    public void setEnableCredentialEvents(boolean enableCredentialEvents) {
        this.enableCredentialEvents = enableCredentialEvents;
    }


    @DataBoundSetter
    public void setEnablePluginEvents(boolean enablePluginEvents) {
        this.enablePluginEvents = enablePluginEvents;
    }


    @DataBoundSetter
    public void setEnableSystemConfigEvents(boolean enableSystemConfigEvents) {
        this.enableSystemConfigEvents = enableSystemConfigEvents;
    }

    @DataBoundSetter
    public void setEnableNodeEvents(boolean enableNodeEvents) {
        this.enableNodeEvents = enableNodeEvents;
    }


    @DataBoundSetter
    public void setAnomalyFailedLogins(boolean anomalyFailedLogins) {
        this.anomalyFailedLogins = anomalyFailedLogins;
    }


    @DataBoundSetter
    public void setAnomalyFailedLoginsThreshold(int anomalyFailedLoginsThreshold) {
        this.anomalyFailedLoginsThreshold = clamp(anomalyFailedLoginsThreshold, 2, 1000);
    }


    @DataBoundSetter
    public void setAnomalyFailedLoginsWindowMinutes(int anomalyFailedLoginsWindowMinutes) {
        this.anomalyFailedLoginsWindowMinutes = clamp(anomalyFailedLoginsWindowMinutes, 1, 1440);
    }

    @DataBoundSetter
    public void setAnomalyUnusualIp(boolean anomalyUnusualIp) {
        this.anomalyUnusualIp = anomalyUnusualIp;
    }

    @DataBoundSetter
    public void setAnomalyUnusualIpWindowMinutes(int anomalyUnusualIpWindowMinutes) {
        this.anomalyUnusualIpWindowMinutes = clamp(anomalyUnusualIpWindowMinutes, 1, 1440);
    }

    @DataBoundSetter
    public void setAnomalyMultiIpLogin(boolean anomalyMultiIpLogin) {
        this.anomalyMultiIpLogin = anomalyMultiIpLogin;
    }

    @DataBoundSetter
    public void setAnomalyMultiIpLoginThreshold(int anomalyMultiIpLoginThreshold) {
        this.anomalyMultiIpLoginThreshold = clamp(anomalyMultiIpLoginThreshold, 2, 100);
    }

    @DataBoundSetter
    public void setAnomalyMultiIpLoginWindowMinutes(int anomalyMultiIpLoginWindowMinutes) {
        this.anomalyMultiIpLoginWindowMinutes = clamp(anomalyMultiIpLoginWindowMinutes, 1, 1440);
    }

    @DataBoundSetter
    public void setAnomalySuspiciousAuth(boolean anomalySuspiciousAuth) {
        this.anomalySuspiciousAuth = anomalySuspiciousAuth;
    }

    @DataBoundSetter
    public void setAnomalyAdminPrivilegeChanges(boolean anomalyAdminPrivilegeChanges) {
        this.anomalyAdminPrivilegeChanges = anomalyAdminPrivilegeChanges;
    }

    @DataBoundSetter
    public void setAnomalyUserLifecycle(boolean anomalyUserLifecycle) {
        this.anomalyUserLifecycle = anomalyUserLifecycle;
    }

    @DataBoundSetter
    public void setAnomalyUserLifecycleThreshold(int anomalyUserLifecycleThreshold) {
        this.anomalyUserLifecycleThreshold = clamp(anomalyUserLifecycleThreshold, 1, 100);
    }

    @DataBoundSetter
    public void setAnomalyUserLifecycleWindowMinutes(int anomalyUserLifecycleWindowMinutes) {
        this.anomalyUserLifecycleWindowMinutes = clamp(anomalyUserLifecycleWindowMinutes, 1, 1440);
    }

    @DataBoundSetter
    public void setEnableDashboardStats(boolean enableDashboardStats) {
        this.enableDashboardStats = enableDashboardStats;
    }

    @DataBoundSetter
    public void setEnableAnomalyDetection(boolean enableAnomalyDetection) {
        this.enableAnomalyDetection = enableAnomalyDetection;
    }


    @DataBoundSetter
    public void setEnableRiskLevels(boolean enableRiskLevels) {
        this.enableRiskLevels = enableRiskLevels;
    }

    public boolean isEnableAnomalyBanner() {
        return enableAnomalyBanner == null || enableAnomalyBanner;
    }

    @DataBoundSetter
    public void setEnableAnomalyBanner(boolean enableAnomalyBanner) {
        this.enableAnomalyBanner = enableAnomalyBanner;
    }


    @DataBoundSetter
    public void setDisplayTimeZoneId(String displayTimeZoneId) {
        this.displayTimeZoneId = sanitizeTimeZoneId(displayTimeZoneId);
    }


    @DataBoundSetter
    public void setShowMetricTotal(boolean showMetricTotal) {
        this.showMetricTotal = showMetricTotal;
    }


    @DataBoundSetter
    public void setShowMetricLogins(boolean showMetricLogins) {
        this.showMetricLogins = showMetricLogins;
    }


    @DataBoundSetter
    public void setShowMetricFailedLogins(boolean showMetricFailedLogins) {
        this.showMetricFailedLogins = showMetricFailedLogins;
    }


    @DataBoundSetter
    public void setShowMetricBuilds(boolean showMetricBuilds) {
        this.showMetricBuilds = showMetricBuilds;
    }


    @DataBoundSetter
    public void setShowMetricJobs(boolean showMetricJobs) {
        this.showMetricJobs = showMetricJobs;
    }


    @DataBoundSetter
    public void setShowMetricConfig(boolean showMetricConfig) {
        this.showMetricConfig = showMetricConfig;
    }


    @DataBoundSetter
    public void setEnableCsvExport(boolean enableCsvExport) {
        this.enableCsvExport = enableCsvExport;
    }


    @DataBoundSetter
    public void setEnableJsonExport(boolean enableJsonExport) {
        this.enableJsonExport = enableJsonExport;
    }


    @DataBoundSetter
    public void setEnableAuditApi(boolean enableAuditApi) {
        this.enableAuditApi = enableAuditApi;
    }


    @DataBoundSetter
    public void setEnableEmailAlerts(boolean enableEmailAlerts) {
        this.enableEmailAlerts = enableEmailAlerts;
    }

    //add
    @DataBoundSetter
    public void setEnableWebhookAlerts(boolean enableWebhookAlerts) {
        this.enableWebhookAlerts = enableWebhookAlerts;
    }


    @DataBoundSetter
    public void setAlertEmailAddresses(String alertEmailAddresses) {
        this.alertEmailAddresses = alertEmailAddresses;
    }

    @DataBoundSetter
    public void setEmailEnvironmentIdentifier(String emailEnvironmentIdentifier) {
        this.emailEnvironmentIdentifier = normalizeEmailSubjectLabel(emailEnvironmentIdentifier);
    }

    @DataBoundSetter
    public void setEmailCustomMessage(String emailCustomMessage) {
        this.emailCustomMessage = normalizeMultilineText(emailCustomMessage);
    }

    @DataBoundSetter
    public void setEmailSignature(String emailSignature) {
        this.emailSignature = normalizeMultilineText(emailSignature);
    }

    @DataBoundSetter
    public void setEnableCriticalEmailAlerts(boolean enableCriticalEmailAlerts) {
        this.enableCriticalEmailAlerts = enableCriticalEmailAlerts;
    }

    @DataBoundSetter
    public void setEmailAlertFilter(String emailAlertFilter) {
        this.emailAlertFilter = emailAlertFilter != null ? emailAlertFilter.trim() : "";
    }

    //add
    @DataBoundSetter
    public void setWebhookUrl(String webhookUrl) {
        this.webhookUrl = webhookUrl;
    }

    @DataBoundSetter
    public void setEnableMultiWebhook(boolean enableMultiWebhook) {
        this.enableMultiWebhook = enableMultiWebhook;
    }

    @DataBoundSetter
    public void setWebhookEndpoints(List<WebhookEndpoint> webhookEndpoints) {
        if (webhookEndpoints == null || webhookEndpoints.isEmpty()) {
            this.webhookEndpoints = new CopyOnWriteArrayList<>();
            return;
        }
        List<WebhookEndpoint> cleaned = new ArrayList<>();
        for (WebhookEndpoint ep : webhookEndpoints) {
            if (ep != null && !ep.getPlainWebhookUrl().isEmpty()) {
                cleaned.add(ep);
            }
        }
        this.webhookEndpoints = new CopyOnWriteArrayList<>(cleaned);
    }


    @DataBoundSetter
    public void setLogRetentionDays(int logRetentionDays) {
        this.logRetentionDays = clamp(logRetentionDays, 0, 3650);
    }


    @DataBoundSetter
    public void setMaxLogFileSizeMB(int maxLogFileSizeMB) {
        this.maxLogFileSizeMB = clamp(maxLogFileSizeMB, 1, 1024);
    }


    @DataBoundSetter
    public void setEnableLogRotation(boolean enableLogRotation) {
        this.enableLogRotation = enableLogRotation;
        this.logRotationControlRestored = true;
        this.logRotationRecoveredOnLoad = false;
    }

    boolean consumeLogRotationRecoveredOnLoad() {
        boolean recovered = logRotationRecoveredOnLoad;
        logRotationRecoveredOnLoad = false;
        return recovered;
    }


    @DataBoundSetter
    public void setStartupGracePeriodSeconds(int startupGracePeriodSeconds) {
        this.startupGracePeriodSeconds = clamp(startupGracePeriodSeconds, 5, 300);
        StartupPhaseManager.setGracePeriodSeconds(this.startupGracePeriodSeconds);
    }


    @DataBoundSetter
    public void setBatchWriteSize(int batchWriteSize) {
        this.batchWriteSize = clamp(batchWriteSize, 1, 10000);
    }


    @DataBoundSetter
    public void setBatchFlushIntervalSeconds(int batchFlushIntervalSeconds) {
        this.batchFlushIntervalSeconds = clamp(batchFlushIntervalSeconds, 1, 300);
    }


    @DataBoundSetter
    public void setMaskTokens(boolean maskTokens) {
        this.maskTokens = maskTokens;
    }


    @DataBoundSetter
    public void setMaskEmailAddresses(boolean maskEmailAddresses) {
        this.maskEmailAddresses = maskEmailAddresses;
    }


    @DataBoundSetter
    public void setMaskCreditCards(boolean maskCreditCards) {
        this.maskCreditCards = maskCreditCards;
    }


    // --- Getters ---

    public boolean isEnableAuthenticationEvents() { return enableAuthenticationEvents; }
    public boolean isEnableBuildEvents() { return enableBuildEvents; }
    public boolean isEnableJobConfigEvents() { return enableJobConfigEvents; }
    public boolean isEnableCredentialEvents() { return enableCredentialEvents; }
    public boolean isEnablePluginEvents() { return enablePluginEvents; }
    public boolean isEnableSystemConfigEvents() { return enableSystemConfigEvents; }
    public boolean isEnableNodeEvents() { return enableNodeEvents; }

    public int getFailedLoginThreshold() { return failedLoginThreshold; }
    public int getFailedLoginTimeWindowMinutes() { return failedLoginTimeWindowMinutes; }

    // Anomaly Detection & Insights getters
    public boolean isAnomalyFailedLogins() { return anomalyFailedLogins; }
    public int getAnomalyFailedLoginsThreshold() { return anomalyFailedLoginsThreshold; }
    public int getAnomalyFailedLoginsWindowMinutes() { return anomalyFailedLoginsWindowMinutes; }
    public int getAnomalyCredentialChangesThreshold() { return anomalyCredentialChangesThreshold; }
    public int getAnomalyPluginChangesThreshold() { return anomalyPluginChangesThreshold; }
    public int getAnomalyGlobalConfigChangesThreshold() { return anomalyGlobalConfigChangesThreshold; }
    public int getAnomalyJobConfigChangesThreshold() { return anomalyJobConfigChangesThreshold; }
    public int getAnomalySecurityConfigChangesThreshold() { return anomalySecurityConfigChangesThreshold; }
    public int getAnomalyBuildFailuresThreshold() { return anomalyBuildFailuresThreshold; }

    // Phase 2 getters
    public boolean isAnomalyUnusualIp() { return anomalyUnusualIp; }
    public int getAnomalyUnusualIpWindowMinutes() { return anomalyUnusualIpWindowMinutes; }
    public boolean isAnomalyMultiIpLogin() { return anomalyMultiIpLogin; }
    public int getAnomalyMultiIpLoginThreshold() { return anomalyMultiIpLoginThreshold; }
    public int getAnomalyMultiIpLoginWindowMinutes() { return anomalyMultiIpLoginWindowMinutes; }
    public boolean isAnomalySuspiciousAuth() { return anomalySuspiciousAuth; }
    public boolean isAnomalyAdminPrivilegeChanges() { return anomalyAdminPrivilegeChanges; }
    public boolean isAnomalyUserLifecycle() { return anomalyUserLifecycle; }
    public int getAnomalyUserLifecycleThreshold() { return anomalyUserLifecycleThreshold; }
    public int getAnomalyUserLifecycleWindowMinutes() { return anomalyUserLifecycleWindowMinutes; }

    public int getLogRetentionDays() { return logRetentionDays; }
    public int getMaxLogFileSizeMB() { return maxLogFileSizeMB; }
    public long getMaxLogFileSizeBytes() { return (long) maxLogFileSizeMB * 1024L * 1024L; }
    public boolean isEnableLogRotation() { return enableLogRotation; }

    public int getStartupGracePeriodSeconds() { return startupGracePeriodSeconds; }

    public boolean isEnableAnomalyDetection() { return enableAnomalyDetection == null || enableAnomalyDetection; }

    public boolean isAnyAnomalyRuleEnabled() {
        if (!isEnableAnomalyDetection()) {
            return false;
        }
        return (anomalyFailedLogins != null && anomalyFailedLogins)
                || anomalyUnusualIp
                || anomalyMultiIpLogin
                || anomalySuspiciousAuth
                || anomalyAdminPrivilegeChanges
                || anomalyUserLifecycle;
    }
    public int getBatchWriteSize() { return batchWriteSize; }
    public int getBatchFlushIntervalSeconds() { return batchFlushIntervalSeconds; }

    public boolean isMaskTokens() { return maskTokens; }
    public boolean isMaskEmailAddresses() { return maskEmailAddresses; }
    public boolean isMaskCreditCards() { return maskCreditCards; }

    public boolean isEnableEmailAlerts() { return enableEmailAlerts; }
    public String getAlertEmailAddresses() { return alertEmailAddresses != null ? alertEmailAddresses : ""; }
    public String getEmailEnvironmentIdentifier() { return normalizeEmailSubjectLabel(emailEnvironmentIdentifier); }
    public String getEmailCustomMessage() { return emailCustomMessage != null ? emailCustomMessage : ""; }
    public String getEmailSignature() { return emailSignature != null ? emailSignature : EmailDispatcher.DEFAULT_EMAIL_SIGNATURE; }
    public boolean isEnableCriticalEmailAlerts() { return enableCriticalEmailAlerts != null && enableCriticalEmailAlerts; }
    public String getEmailAlertFilter() { return emailAlertFilter != null ? emailAlertFilter : ""; }
    public boolean isEnableWebhookAlerts() { return enableWebhookAlerts; }
    public String getWebhookUrl() { return webhookUrl != null ? webhookUrl : ""; }
    public boolean isEnableMultiWebhook() { return enableMultiWebhook != null ? enableMultiWebhook : false; }

    public List<WebhookEndpoint> getWebhookEndpoints() {
        if (webhookEndpoints == null) {
            webhookEndpoints = new CopyOnWriteArrayList<>();
        }
        return Collections.unmodifiableList(webhookEndpoints);
    }

    /**
     * Resolves active webhook endpoints for a given security event.
     * If multi-channel routing is enabled and endpoints are configured, routes to matching endpoints.
     * Otherwise, falls back to the legacy single webhook URL if configured.
     */
    public List<WebhookEndpoint> resolveActiveEndpoints(String eventType, String severity, String action) {
        List<WebhookEndpoint> targets = new ArrayList<>();
        if (!isEnableWebhookAlerts()) {
            return targets;
        }
        if (isEnableMultiWebhook() && webhookEndpoints != null && !webhookEndpoints.isEmpty()) {
            for (WebhookEndpoint ep : webhookEndpoints) {
                if (ep != null && ep.matches(eventType, severity, action)) {
                    targets.add(ep);
                }
            }
        } else if (webhookUrl != null && !webhookUrl.trim().isEmpty()) {
            WebhookEndpoint defaultEp = new WebhookEndpoint("Default Webhook", Secret.fromString(webhookUrl.trim()));
            defaultEp.setScope(WebhookEndpoint.SCOPE_ALL);
            defaultEp.setMinSeverity("HIGH");
            if (defaultEp.matches(eventType, severity, action)) {
                targets.add(defaultEp);
            }
        }
        return targets;
    }

    @POST
    public FormValidation doTestWebhookUrl(@QueryParameter String webhookUrl) {
        Jenkins jenkins = Jenkins.getInstanceOrNull();
        if (jenkins != null) {
            jenkins.checkPermission(Jenkins.ADMINISTER);
        }
        return WebhookEndpoint.testWebhookConnection(webhookUrl);
    }

    @POST
    public FormValidation doTestEmailAlert(
            @QueryParameter String alertEmailAddresses,
            @QueryParameter String emailEnvironmentIdentifier,
            @QueryParameter String emailCustomMessage,
            @QueryParameter String emailSignature) {
        Jenkins jenkins = Jenkins.getInstanceOrNull();
        if (jenkins != null) {
            jenkins.checkPermission(Jenkins.ADMINISTER);
        }
        return EmailDispatcher.getInstance().sendTestEmail(
                alertEmailAddresses, emailEnvironmentIdentifier, emailCustomMessage, emailSignature);
    }

    public boolean isEnableRiskLevels() { return enableRiskLevels; }
    public boolean isEnableDashboardStats() { return enableDashboardStats; }
    public String getDisplayTimeZoneId() { return sanitizeTimeZoneId(displayTimeZoneId); }
    public String getDisplayTimeZoneDisplayName() {
        return toDisplayTimeZoneLabel(getDisplayTimeZoneId());
    }
    public ZoneId getDisplayTimeZone() {
        return ZoneId.of(getDisplayTimeZoneId());
    }
    public List<String> getAvailableDisplayTimeZoneIds() {
        return AVAILABLE_DISPLAY_TIME_ZONES;
    }
    public List<String> getPopularDisplayTimeZoneIds() {
        return AVAILABLE_DISPLAY_TIME_ZONES;
    }
    public String getAvailableDisplayTimeZonesJson() {
        return new com.google.gson.Gson().toJson(toDisplayTimeZoneOptions(AVAILABLE_DISPLAY_TIME_ZONES));
    }
    public String getPopularDisplayTimeZonesJson() {
        return getAvailableDisplayTimeZonesJson();
    }

    @GET
    public ListBoxModel doFillDisplayTimeZoneIdItems() {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        ListBoxModel items = new ListBoxModel();
        String selectedTimeZone = getDisplayTimeZoneId();
        for (String timeZoneId : AVAILABLE_DISPLAY_TIME_ZONES) {
            items.add(new ListBoxModel.Option(
                    toDisplayTimeZoneLabel(timeZoneId),
                    timeZoneId,
                    timeZoneId.equals(selectedTimeZone)));
        }
        return items;
    }
    public boolean isShowMetricTotal() { return showMetricTotal; }
    public boolean isShowMetricLogins() { return showMetricLogins; }
    public boolean isShowMetricFailedLogins() { return showMetricFailedLogins; }
    public boolean isShowMetricBuilds() { return showMetricBuilds; }
    public boolean isShowMetricJobs() { return showMetricJobs; }
    public boolean isShowMetricConfig() { return showMetricConfig; }

    public boolean isEnableCsvExport() { return enableCsvExport; }
    public boolean isEnableJsonExport() { return enableJsonExport; }

    public boolean isEnableAuditApi() { return enableAuditApi; }

    /** Return anomaly detection rules as a JSON string for dashboard JS consumption. */
    public String getAnomalyConfigJson() {
        Map<String, Object> anomalyConfig = new LinkedHashMap<>();
        anomalyConfig.put("failedLoginsThreshold", anomalyFailedLoginsThreshold);
        anomalyConfig.put("credentialChangesThreshold", anomalyCredentialChangesThreshold);
        anomalyConfig.put("pluginChangesThreshold", anomalyPluginChangesThreshold);
        anomalyConfig.put("globalConfigChangesThreshold", anomalyGlobalConfigChangesThreshold);
        anomalyConfig.put("jobConfigChangesThreshold", anomalyJobConfigChangesThreshold);
        anomalyConfig.put("securityConfigChangesThreshold", anomalySecurityConfigChangesThreshold);
        anomalyConfig.put("buildFailuresThreshold", anomalyBuildFailuresThreshold);
        anomalyConfig.put("unusualIpEnabled", anomalyUnusualIp);
        anomalyConfig.put("unusualIpWindowMinutes", anomalyUnusualIpWindowMinutes);
        anomalyConfig.put("multiIpLoginEnabled", anomalyMultiIpLogin);
        anomalyConfig.put("multiIpLoginThreshold", anomalyMultiIpLoginThreshold);
        anomalyConfig.put("multiIpLoginWindowMinutes", anomalyMultiIpLoginWindowMinutes);
        anomalyConfig.put("suspiciousAuthEnabled", anomalySuspiciousAuth);
        anomalyConfig.put("adminPrivilegeChangesEnabled", anomalyAdminPrivilegeChanges);
        anomalyConfig.put("userLifecycleEnabled", anomalyUserLifecycle);
        anomalyConfig.put("userLifecycleThreshold", anomalyUserLifecycleThreshold);
        anomalyConfig.put("userLifecycleWindowMinutes", anomalyUserLifecycleWindowMinutes);
        return new com.google.gson.Gson().toJson(anomalyConfig);
    }

    private static String toDisplayTimeZoneLabel(String timeZoneId) {
        String sanitized = sanitizeTimeZoneId(timeZoneId);
        String alias = DISPLAY_TIME_ZONE_ALIASES.get(sanitized);
        String label = alias != null ? alias + " (" + sanitized + ")" : sanitized;
        if (sanitized.equals(canonicalizeTimeZoneId(ZoneId.systemDefault().getId()))) {
            return "System Default - " + label;
        }
        return label;
    }

    private static String toDisplayTimeZoneSearchText(String timeZoneId) {
        String sanitized = sanitizeTimeZoneId(timeZoneId);
        String alias = DISPLAY_TIME_ZONE_ALIASES.getOrDefault(sanitized, "");
        String extraAliases = DISPLAY_TIME_ZONE_SEARCH_ALIASES.getOrDefault(sanitized, "");
        return String.join(" ",
                sanitized,
                toDisplayTimeZoneLabel(sanitized),
                alias,
                extraAliases,
                toDisplayTimeZoneOffset(sanitized)).trim();
    }

    private static List<Map<String, String>> toDisplayTimeZoneOptions(List<String> zoneIds) {
        List<Map<String, String>> options = new ArrayList<>();
        for (String zoneId : zoneIds) {
            Map<String, String> option = new LinkedHashMap<>();
            String sanitized = sanitizeTimeZoneId(zoneId);
            option.put("id", sanitized);
            option.put("label", toDisplayTimeZoneLabel(sanitized));
            option.put("offset", toDisplayTimeZoneOffset(sanitized));
            option.put("searchText", toDisplayTimeZoneSearchText(sanitized));
            options.add(option);
        }
        return options;
    }

    private static String toDisplayTimeZoneOffset(String timeZoneId) {
        ZoneOffset offset = ZoneId.of(sanitizeTimeZoneId(timeZoneId))
                .getRules()
                .getOffset(Instant.now());
        return formatUtcOffset(offset);
    }

    private static String formatUtcOffset(ZoneOffset offset) {
        int totalSeconds = offset.getTotalSeconds();
        int totalMinutes = Math.abs(totalSeconds / 60);
        int hours = totalMinutes / 60;
        int minutes = totalMinutes % 60;
        char sign = totalSeconds >= 0 ? '+' : '-';
        return String.format("UTC%c%02d:%02d", sign, hours, minutes);
    }

    private static String normalizeEmailSubjectLabel(String value) {
        if (value == null) {
            return EmailDispatcher.DEFAULT_EMAIL_SUBJECT_LABEL;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? EmailDispatcher.DEFAULT_EMAIL_SUBJECT_LABEL : trimmed;
    }

    private static String normalizeMultilineText(String value) {
        return value != null ? value.replace("\r\n", "\n").replace("\r", "\n").trim() : "";
    }

    private static String escapeJsonString(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "");
    }
}
