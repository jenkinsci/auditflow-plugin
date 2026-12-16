package io.jenkins.plugins.auditlogger;

import hudson.ExtensionList;
import hudson.diagnosis.OldDataMonitor;
import hudson.util.ListBoxModel;
import jenkins.model.Jenkins;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.htmlunit.FailingHttpStatusCodeException;
import org.htmlunit.html.HtmlCheckBoxInput;
import org.htmlunit.html.HtmlForm;
import org.htmlunit.html.HtmlPage;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.junit.jupiter.api.Test;
import org.kohsuke.stapler.verb.GET;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZoneId;
import java.util.List;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@WithJenkins
class AuditLoggerConfigurationTest {

    @Test
    void freshConfigurationDefaultsToSystemTimezone(JenkinsRule j) {
        AuditLoggerConfiguration configuration = AuditLoggerConfiguration.get();

        assertEquals(AuditLoggerConfiguration.canonicalizeTimeZoneId(ZoneId.systemDefault().getId()),
            configuration.getDisplayTimeZoneId());
    }

    @Test
    void settersClampValuesAndSanitizeDisplayTimezone(JenkinsRule j) {
        AuditLoggerConfiguration configuration = AuditLoggerConfiguration.get();

        configuration.setLogRetentionDays(-10);
        configuration.setMaxLogFileSizeMB(5_000);
        configuration.setStartupGracePeriodSeconds(1);
        configuration.setBatchWriteSize(0);
        configuration.setBatchFlushIntervalSeconds(999);
        configuration.setDisplayTimeZoneId("not/a-time-zone");

        assertEquals(0, configuration.getLogRetentionDays());
        assertEquals(1_024, configuration.getMaxLogFileSizeMB());
        assertEquals(5, configuration.getStartupGracePeriodSeconds());
        assertEquals(1, configuration.getBatchWriteSize());
        assertEquals(300, configuration.getBatchFlushIntervalSeconds());
        assertEquals("UTC", configuration.getDisplayTimeZoneId());

        configuration.setDisplayTimeZoneId("Europe/Berlin");
        assertEquals("Europe/Berlin", configuration.getDisplayTimeZoneId());

        configuration.setDisplayTimeZoneId("America/New_York");
        assertEquals("America/New_York", configuration.getDisplayTimeZoneId());
    }

    @Test
    void timezoneOptionsMatchSupportedIanaValues(JenkinsRule j) {
        AuditLoggerConfiguration configuration = AuditLoggerConfiguration.get();

        ListBoxModel items = configuration.doFillDisplayTimeZoneIdItems();

        assertTrue(items.size() > 100);
        // Verify list contains known timezones
        assertTrue(items.stream().anyMatch(option -> "UTC".equals(option.value)));
        assertTrue(items.stream().anyMatch(option -> "Europe/Berlin".equals(option.value)));
        // Verify first item is not empty
        assertNotNull(items.get(0).value);
        assertFalse(items.get(0).value.isEmpty());
    }

    @Test
    void timezoneOptionsJsonIncludesOffsetMetadata(JenkinsRule j) {
        AuditLoggerConfiguration configuration = AuditLoggerConfiguration.get();
        JSONArray options = JSONArray.fromObject(configuration.getAvailableDisplayTimeZonesJson());

        assertTrue(options.size() > 100);

        // Verify first item has required fields
        JSONObject first = options.getJSONObject(0);
        assertNotNull(first.getString("id"));
        assertFalse(first.getString("id").isEmpty());
        assertTrue(first.getString("label").length() > 0);
        assertFalse(first.getString("offset").isBlank());

        JSONObject utc = findOption(options, "UTC");
        assertEquals("UTC", utc.getString("id"));
        assertTrue(utc.getString("label").contains("UTC"));
        assertFalse(utc.getString("offset").isBlank());

        JSONObject berlin = findOption(options, "Europe/Berlin");
        assertEquals("Europe/Berlin", berlin.getString("id"));
        assertEquals("Europe/Berlin", berlin.getString("label"));

        JSONObject kolkata = findOption(options, "Asia/Kolkata");
        assertTrue(kolkata.getString("label").contains("India Standard Time"));
        assertTrue(kolkata.getString("searchText").contains("Chennai"));
        assertTrue(kolkata.getString("searchText").contains("India Standard Time"));
    }

    @Test
    void displayTimeZoneItemsEndpointIsAnnotatedGet() throws Exception {
        assertTrue(AuditLoggerConfiguration.class
                .getMethod("doFillDisplayTimeZoneIdItems")
                .isAnnotationPresent(GET.class));
    }

    @Test
    void displayTimeZoneItemsEndpointRequiresAdminPermission(JenkinsRule j) {
        j.jenkins.setSecurityRealm(j.createDummySecurityRealm());
        j.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                .grant(Jenkins.READ)
                .everywhere()
                .toEveryone());

        JenkinsRule.WebClient webClient = j.createWebClient();
        FailingHttpStatusCodeException failure = assertThrows(FailingHttpStatusCodeException.class,
                () -> webClient.goTo(
                        "descriptorByName/io.jenkins.plugins.auditlogger.AuditLoggerConfiguration/fillDisplayTimeZoneIdItems",
                        "application/json"));

        assertEquals(403, failure.getStatusCode());
    }

    @Test
    void webhookUrlSetterSupportsSimpleSingleDestination(JenkinsRule j) {
        AuditLoggerConfiguration configuration = AuditLoggerConfiguration.get();

        configuration.setEnableWebhookAlerts(true);
        configuration.setWebhookUrl("https://example.invalid/audit");
        assertTrue(configuration.isEnableWebhookAlerts());
        assertEquals("https://example.invalid/audit", configuration.getWebhookUrl());
    }

    @Test
    void configureJsonSupportsOptionalBlockPayloads(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration configuration = new AuditLoggerConfiguration();
        JSONObject json = new JSONObject();
        JSONObject emailAlerts = new JSONObject();
        JSONObject webhookAlerts = new JSONObject();
        JSONObject failedLoginDetection = new JSONObject();
        JSONObject dashboardStats = new JSONObject();

        emailAlerts.put("alertEmailAddresses", "secops@example.com, admins@example.com");
        webhookAlerts.put("webhookUrl", "https://hooks.slack.com/services/T000/B000/XXXX");
        failedLoginDetection.put("anomalyFailedLoginsThreshold", 4);
        failedLoginDetection.put("anomalyFailedLoginsWindowMinutes", 12);
        dashboardStats.put("showMetricTotal", true);
        dashboardStats.put("showMetricLogins", false);
        dashboardStats.put("showMetricFailedLogins", true);
        dashboardStats.put("showMetricBuilds", true);
        dashboardStats.put("showMetricJobs", false);
        dashboardStats.put("showMetricConfig", true);

        json.put("enableEmailAlerts", emailAlerts);
        json.put("enableWebhookAlerts", webhookAlerts);
        json.put("anomalyFailedLogins", failedLoginDetection);
        json.put("enableDashboardStats", dashboardStats);

        configuration.configure((org.kohsuke.stapler.StaplerRequest2) null, json);

        assertTrue(configuration.isEnableEmailAlerts());
        assertEquals("secops@example.com, admins@example.com", configuration.getAlertEmailAddresses());
        assertTrue(configuration.isEnableWebhookAlerts());
        assertEquals("https://hooks.slack.com/services/T000/B000/XXXX", configuration.getWebhookUrl());
        assertTrue(configuration.isAnomalyFailedLogins());
        assertEquals(4, configuration.getAnomalyFailedLoginsThreshold());
        assertEquals(12, configuration.getAnomalyFailedLoginsWindowMinutes());
        assertTrue(configuration.isEnableDashboardStats());
        assertTrue(configuration.isShowMetricTotal());
        assertFalse(configuration.isShowMetricLogins());
        assertTrue(configuration.isShowMetricFailedLogins());
        assertTrue(configuration.isShowMetricBuilds());
        assertFalse(configuration.isShowMetricJobs());
        assertTrue(configuration.isShowMetricConfig());
    }

    @Test
    void configurePageShowsPhaseOneSectionsAndWebhookGuidance(JenkinsRule j) throws Exception {
        JenkinsRule.WebClient webClient = j.createWebClient();
        HtmlPage page = webClient.goTo("configure");
        String html = page.getWebResponse().getContentAsString();

        assertTrue(html.contains("Event Logging Controls"));
        assertTrue(html.contains("Operational Monitoring &amp; Export"));
        assertTrue(html.contains("Display Time Zone"));
        assertTrue(html.contains("Alert Notifications &amp; Webhooks"));
        assertTrue(html.contains("Export and Integrations"));
        assertTrue(html.contains("Advanced"));
        assertTrue(html.contains("Enter a valid HTTP webhook endpoint"));
        assertTrue(html.contains("https://hooks.slack.com/services/T000/B000/XXXX"));
        assertTrue(html.contains("/auditflow/api"));

        int eventLoggingIndex = html.indexOf("Event Logging Controls");
        int anomalyIndex = html.indexOf("Security Anomaly Detection");
        int notificationsIndex = html.indexOf("Alert Notifications &amp; Webhooks");
        int operationalIndex = html.indexOf("Operational Monitoring &amp; Export");
        int timeZoneIndex = html.indexOf("Display Time Zone");
        int exportIndex = html.indexOf("Export and Integrations");

        assertTrue(eventLoggingIndex < anomalyIndex, "Event Logging before Anomaly Detection");
        assertTrue(anomalyIndex < notificationsIndex, "Anomaly Detection before Notifications");
        assertTrue(notificationsIndex < operationalIndex, "Notifications before Operational Monitoring");
        assertTrue(operationalIndex < timeZoneIndex, "Operational Monitoring before Display Time Zone");
        assertTrue(timeZoneIndex < exportIndex, "Display Time Zone before Export and Integrations");
    }

    @Test
    void multiWebhookConfigurationJsonBinding(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration configuration = new AuditLoggerConfiguration();
        JSONObject json = new JSONObject();
        JSONObject webhookAlerts = new JSONObject();
        webhookAlerts.put("webhookUrl", "https://default.example.com/webhook");

        JSONObject multiWebhook = new JSONObject();
        net.sf.json.JSONArray endpoints = new net.sf.json.JSONArray();

        JSONObject ep1 = new JSONObject();
        ep1.put("name", "SecOps Slack");
        ep1.put("channel", "#secops-urgent");
        ep1.put("webhookUrl", "https://hooks.slack.com/services/T00/B00/SEC");
        ep1.put("enabled", true);
        ep1.put("scope", "CRITICAL_LOGS_ONLY");
        ep1.put("minSeverity", "CRITICAL");
        ep1.put("actionFilter", "SCRIPT_CONSOLE_ACCESS");
        endpoints.add(ep1);

        JSONObject ep2 = new JSONObject();
        ep2.put("name", "DevOps Alerts");
        ep2.put("channel", "#devops");
        ep2.put("webhookUrl", "https://hooks.slack.com/services/T00/B00/DEV");
        ep2.put("enabled", true);
        ep2.put("scope", "ALL_ALERTS");
        ep2.put("minSeverity", "HIGH");
        endpoints.add(ep2);

        multiWebhook.put("webhookEndpoints", endpoints);
        webhookAlerts.put("enableMultiWebhook", multiWebhook);
        json.put("enableWebhookAlerts", webhookAlerts);

        configuration.configure((org.kohsuke.stapler.StaplerRequest2) null, json);

        assertTrue(configuration.isEnableWebhookAlerts());
        assertEquals("https://default.example.com/webhook", configuration.getWebhookUrl());
        assertTrue(configuration.isEnableMultiWebhook());
        assertEquals(2, configuration.getWebhookEndpoints().size());

        WebhookEndpoint endpoint1 = configuration.getWebhookEndpoints().get(0);
        assertEquals("SecOps Slack", endpoint1.getName());
        assertEquals("#secops-urgent", endpoint1.getChannel());
        assertEquals("CRITICAL_LOGS_ONLY", endpoint1.getScope());
        assertEquals("CRITICAL", endpoint1.getMinSeverity());
        assertEquals("SCRIPT_CONSOLE_ACCESS", endpoint1.getActionFilter());

        // Now simulate deleting all destinations in UI: form submits enableWebhookAlerts without webhookEndpoints
        JSONObject clearJson = new JSONObject();
        JSONObject clearWebhookAlerts = new JSONObject();
        clearWebhookAlerts.put("webhookUrl", "https://default.example.com/webhook");
        clearJson.put("enableWebhookAlerts", clearWebhookAlerts);

        configuration.configure((org.kohsuke.stapler.StaplerRequest2) null, clearJson);
        assertTrue(configuration.isEnableWebhookAlerts());
        assertTrue(configuration.getWebhookEndpoints().isEmpty(), "Endpoints should be cleared when none are submitted");
    }

    @Test
    void resolveActiveEndpointsWithProgressiveDisclosure(JenkinsRule j) {
        AuditLoggerConfiguration configuration = new AuditLoggerConfiguration();

        // 1. When webhooks are disabled entirely
        configuration.setEnableWebhookAlerts(false);
        configuration.setWebhookUrl("https://legacy.example.com/webhook");
        assertTrue(configuration.resolveActiveEndpoints("ANOMALY", "HIGH", "TEST").isEmpty());

        // 2. Single webhook mode (multi-webhook disabled)
        configuration.setEnableWebhookAlerts(true);
        configuration.setEnableMultiWebhook(false);
        var singleTargets = configuration.resolveActiveEndpoints("ANOMALY", "HIGH", "TEST");
        assertEquals(1, singleTargets.size());
        assertEquals("https://legacy.example.com/webhook", singleTargets.get(0).getPlainWebhookUrl());

        // Low severity doesn't meet default HIGH threshold on single endpoint
        assertTrue(configuration.resolveActiveEndpoints("ANOMALY", "LOW", "TEST").isEmpty());

        // 3. Multi-webhook mode enabled
        configuration.setEnableMultiWebhook(true);
        WebhookEndpoint epCrit = new WebhookEndpoint("SecOps", "https://hooks.slack.com/secops");
        epCrit.setScope("CRITICAL_LOGS_ONLY");
        epCrit.setMinSeverity("CRITICAL");
        epCrit.setActionFilter("SCRIPT_CONSOLE_ACCESS");

        WebhookEndpoint epAll = new WebhookEndpoint("General", "https://hooks.slack.com/general");
        epAll.setScope("ALL_ALERTS");
        epAll.setMinSeverity("HIGH");

        configuration.setWebhookEndpoints(java.util.List.of(epCrit, epAll));

        // Direct audit log with SCRIPT_CONSOLE_ACCESS & CRITICAL matches BOTH epCrit and epAll
        var targets = configuration.resolveActiveEndpoints("AUDIT_LOG", "CRITICAL", "SCRIPT_CONSOLE_ACCESS");
        assertEquals(2, targets.size());

        // Anomaly alert with HIGH severity matches ONLY epAll
        var anomalyTargets = configuration.resolveActiveEndpoints("ANOMALY", "HIGH", "FAILED_LOGINS");
        assertEquals(1, anomalyTargets.size());
        assertEquals("General", anomalyTargets.get(0).getName());

        // Direct audit log with USER_DELETED & CRITICAL matches ONLY epAll (because epCrit actionFilter is SCRIPT_CONSOLE_ACCESS)
        var userDelTargets = configuration.resolveActiveEndpoints("AUDIT_LOG", "CRITICAL", "USER_DELETED");
        assertEquals(1, userDelTargets.size());
        assertEquals("General", userDelTargets.get(0).getName());
    }

    @Test
    void testWebhookValidation(JenkinsRule j) {
        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        assertEquals(hudson.util.FormValidation.Kind.ERROR, config.doTestWebhookUrl("").kind);
        assertEquals(hudson.util.FormValidation.Kind.ERROR, config.doTestWebhookUrl("ftp://bad.com").kind);
    }

    @Test
    void testConfigurePreservesLogRotationAndDashboardWhenOmitted(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        config.setEnableLogRotation(true);
        config.setEnableDashboardStats(true);

        JSONObject emptyJson = new JSONObject();
        config.configure((org.kohsuke.stapler.StaplerRequest2) null, emptyJson);

        assertTrue(config.isEnableLogRotation(), "Log rotation must remain enabled when omitted from form JSON");
        assertTrue(config.isEnableDashboardStats(), "Dashboard stats must remain enabled when omitted from form JSON");
        assertTrue(config.isEnableAuditApi(), "Audit API must remain enabled when omitted from form JSON");
    }

    @Test
    void testSetWebhookEndpointsFiltersBlankUrls(JenkinsRule j) {
        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        WebhookEndpoint valid = new WebhookEndpoint("Valid", "https://hooks.slack.com/services/123");
        WebhookEndpoint blank1 = new WebhookEndpoint("Blank1", "");
        WebhookEndpoint blank2 = new WebhookEndpoint("Blank2", "   ");

        config.setWebhookEndpoints(List.of(valid, blank1, blank2));

        assertEquals(1, config.getWebhookEndpoints().size());
        assertEquals("Valid", config.getWebhookEndpoints().get(0).getName());
    }

    @Test
    void testEmptyWebhookDestinationsAutoDisablesAlertsOnConfigure(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        config.setWebhookUrl("");

        JSONObject json = new JSONObject();
        json.put("enableWebhookAlerts", true);

        JSONArray endpoints = new JSONArray();
        JSONObject blankEndpoint = new JSONObject();
        blankEndpoint.put("name", "Blank");
        blankEndpoint.put("webhookUrl", "");
        endpoints.add(blankEndpoint);
        json.put("webhookEndpoints", endpoints);

        config.configure((org.kohsuke.stapler.StaplerRequest2) null, json);

        assertFalse(config.isEnableWebhookAlerts(), "Webhook alerts must be disabled when all destinations are empty");
        assertFalse(config.isEnableMultiWebhook(), "Multi-webhook mode must be disabled when all destinations are empty");
        assertTrue(config.getWebhookEndpoints().isEmpty(), "Empty webhook endpoints must be filtered out");
    }

    @Test
    void testValidWebhookDestinationsPreservesAlertsOnConfigure(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        config.setWebhookUrl("");

        JSONObject json = new JSONObject();
        json.put("enableWebhookAlerts", true);

        JSONArray endpoints = new JSONArray();
        JSONObject validEndpoint = new JSONObject();
        validEndpoint.put("name", "Valid Slack");
        validEndpoint.put("webhookUrl", "https://hooks.slack.com/services/T00/B00/X00");
        endpoints.add(validEndpoint);
        json.put("webhookEndpoints", endpoints);

        config.configure((org.kohsuke.stapler.StaplerRequest2) null, json);

        assertTrue(config.isEnableWebhookAlerts(), "Webhook alerts must remain enabled when valid destinations exist");
        assertTrue(config.isEnableMultiWebhook(), "Multi-webhook mode must be enabled when valid destinations exist");
        assertEquals(1, config.getWebhookEndpoints().size());
    }

    @Test
    void testOneTimeRecoveryHealsHistoricallyDisabledLogRotationOnlyOnce(JenkinsRule j) throws Exception {
        Path xmlPath = j.jenkins.getRootDir().toPath()
                .resolve("io.jenkins.plugins.auditlogger.AuditLoggerConfiguration.xml");

        // 1. Legacy poisoned XML (enableLogRotation=false, no logRotationControlRestored marker)
        Files.writeString(xmlPath,
                "<?xml version='1.1' encoding='UTF-8'?>\n"
                        + "<io.jenkins.plugins.auditlogger.AuditLoggerConfiguration>\n"
                        + "  <maxLogFileSizeMB>25</maxLogFileSizeMB>\n"
                        + "  <enableLogRotation>false</enableLogRotation>\n"
                        + "</io.jenkins.plugins.auditlogger.AuditLoggerConfiguration>\n",
                StandardCharsets.UTF_8);

        AuditLoggerConfiguration healed = new AuditLoggerConfiguration();
        assertTrue(healed.isEnableLogRotation(), "Historically poisoned enableLogRotation=false must auto-heal to true");
        assertTrue(healed.consumeLogRotationRecoveredOnLoad(), "Recovery flag should be true once on load");
        assertFalse(healed.consumeLogRotationRecoveredOnLoad(), "Recovery flag should clear after consumption");
        assertEquals(25, healed.getMaxLogFileSizeMB());

        // 2. Explicit disable AFTER checkbox was restored (logRotationControlRestored=true) must be respected
        healed.setEnableLogRotation(false);
        healed.save();

        AuditLoggerConfiguration reloaded = new AuditLoggerConfiguration();
        assertFalse(reloaded.isEnableLogRotation(), "Explicit opt-out after restoration must stay disabled across restarts");
        assertFalse(reloaded.consumeLogRotationRecoveredOnLoad());
    }

    @Test
    void configurePageRendersAndPersistsLogRotationCheckbox(JenkinsRule j) throws Exception {
        JenkinsRule.WebClient webClient = j.createWebClient();
        HtmlPage page = webClient.goTo("configure");
        assertTrue(page.getWebResponse().getContentAsString().contains("Enable automatic log rotation"));

        HtmlForm form = page.getFormByName("config");
        HtmlCheckBoxInput rotationBox = form.getInputByName("enableLogRotation");
        assertTrue(rotationBox.isChecked(), "Auto-rotate checkbox must be checked by default");

        // Uncheck and submit via UI
        rotationBox.setChecked(false);
        j.submit(form);
        assertFalse(AuditLoggerConfiguration.get().isEnableLogRotation(),
                "Unchecking Enable automatic log rotation in UI must persist false");

        // Reload page, re-check and submit via UI
        HtmlPage reload = webClient.goTo("configure");
        HtmlForm form2 = reload.getFormByName("config");
        HtmlCheckBoxInput rotationBox2 = form2.getInputByName("enableLogRotation");
        assertFalse(rotationBox2.isChecked());
        rotationBox2.setChecked(true);
        j.submit(form2);
        assertTrue(AuditLoggerConfiguration.get().isEnableLogRotation(),
                "Checking Enable automatic log rotation in UI must persist true");
    }

    @Test
    void emailCustomizationDefaultsAndXmlMigrationPreserveBlankSignature(JenkinsRule j) throws Exception {
        Path xmlPath = j.jenkins.getRootDir().toPath()
                .resolve("io.jenkins.plugins.auditlogger.AuditLoggerConfiguration.xml");

        // Legacy XML without email customization fields should migrate to defaults
        Files.writeString(xmlPath,
                "<?xml version='1.1' encoding='UTF-8'?>\n"
                        + "<io.jenkins.plugins.auditlogger.AuditLoggerConfiguration>\n"
                        + "  <enableEmailAlerts>true</enableEmailAlerts>\n"
                        + "  <alertEmailAddresses>secops@example.com</alertEmailAddresses>\n"
                        + "</io.jenkins.plugins.auditlogger.AuditLoggerConfiguration>\n",
                StandardCharsets.UTF_8);

        AuditLoggerConfiguration migrated = new AuditLoggerConfiguration();
        assertEquals("AuditFlow", migrated.getEmailEnvironmentIdentifier());
        assertEquals("", migrated.getEmailCustomMessage());
        assertEquals("Thanks,\nJenkins Operations Team", migrated.getEmailSignature());
        assertFalse(migrated.isEnableCriticalEmailAlerts());
        assertEquals("", migrated.getEmailAlertFilter());

        // Intentionally clearing signature to "" must persist across reload
        migrated.setEmailSignature("");
        migrated.setEmailCustomMessage("Escalate immediately to SecOps on-call.");
        migrated.setEmailEnvironmentIdentifier("NPROD Jenkins");
        migrated.setEnableCriticalEmailAlerts(true);
        migrated.setEmailAlertFilter("BRUTE_FORCE_LOGIN, SCRIPT_CONSOLE_ACCESS");
        migrated.save();

        AuditLoggerConfiguration reloaded = new AuditLoggerConfiguration();
        assertEquals("NPROD Jenkins", reloaded.getEmailEnvironmentIdentifier());
        assertEquals("Escalate immediately to SecOps on-call.", reloaded.getEmailCustomMessage());
        assertEquals("", reloaded.getEmailSignature());
        assertTrue(reloaded.isEnableCriticalEmailAlerts());
        assertEquals("BRUTE_FORCE_LOGIN, SCRIPT_CONSOLE_ACCESS", reloaded.getEmailAlertFilter());
    }

    @Test
    void configurePageRendersAndPersistsEmailCustomizationFields(JenkinsRule j) throws Exception {
        JenkinsRule.WebClient webClient = j.createWebClient();
        HtmlPage page = webClient.goTo("configure");
        String html = page.getWebResponse().getContentAsString();

        assertTrue(html.contains("Environment / Controller identifier"));
        assertTrue(html.contains("Email signature"));
        assertTrue(html.contains("Enable alerts for Critical audit events"));
        assertTrue(html.contains("Alert types & categories filter"),
                "Expected picker title in configure HTML");
        assertTrue(html.contains("Send Test Email"));

        HtmlForm form = page.getFormByName("config");
        ((HtmlCheckBoxInput) form.getInputByName("enableEmailAlerts")).setChecked(true);
        form.getInputByName("alertEmailAddresses").setValue("secops@example.com");
        form.getInputByName("emailEnvironmentIdentifier").setValue("PROD Jenkins");
        form.getTextAreaByName("emailCustomMessage").setText("Please investigate promptly.");
        form.getTextAreaByName("emailSignature").setText("Platform Security Team");
        ((HtmlCheckBoxInput) form.getInputByName("enableCriticalEmailAlerts")).setChecked(true);
        form.getInputByName("emailAlertFilter").setValue("ADMIN_PRIVILEGE_CHANGE, SCRIPT_CONSOLE_ACCESS");
        j.submit(form);

        AuditLoggerConfiguration saved = AuditLoggerConfiguration.get();
        assertTrue(saved.isEnableEmailAlerts());
        assertEquals("secops@example.com", saved.getAlertEmailAddresses());
        assertEquals("PROD Jenkins", saved.getEmailEnvironmentIdentifier());
        assertEquals("Please investigate promptly.", saved.getEmailCustomMessage());
        assertEquals("Platform Security Team", saved.getEmailSignature());
        assertTrue(saved.isEnableCriticalEmailAlerts());
        assertEquals("ADMIN_PRIVILEGE_CHANGE, SCRIPT_CONSOLE_ACCESS", saved.getEmailAlertFilter());
    }

    @Test
    void legacyRemovedXmlFieldsLoadCleanlyWithoutOldDataMonitorErrors(JenkinsRule j) throws Exception {
        Path xmlPath = j.jenkins.getRootDir().toPath()
                .resolve("io.jenkins.plugins.auditlogger.AuditLoggerConfiguration.xml");

        Files.writeString(xmlPath,
                "<?xml version='1.1' encoding='UTF-8'?>\n"
                        + "<io.jenkins.plugins.auditlogger.AuditLoggerConfiguration>\n"
                        + "  <enablePipelineEvents>true</enablePipelineEvents>\n"
                        + "  <enableApiEvents>false</enableApiEvents>\n"
                        + "  <anomalyCredentialChanges>true</anomalyCredentialChanges>\n"
                        + "  <anomalyOffHoursAdmin>true</anomalyOffHoursAdmin>\n"
                        + "  <enableAlertEngine>true</enableAlertEngine>\n"
                        + "  <enableMetricsCollection>true</enableMetricsCollection>\n"
                        + "  <enableComplianceReports>true</enableComplianceReports>\n"
                        + "  <enableAdvancedIndexing>true</enableAdvancedIndexing>\n"
                        + "  <enablePdfExport>true</enablePdfExport>\n"
                        + "  <webhookEndpoints>\n"
                        + "    <io.jenkins.plugins.auditlogger.WebhookEndpoint>\n"
                        + "      <name>Legacy Hook</name>\n"
                        + "      <webhookUrl>https://hooks.example.com/legacy</webhookUrl>\n"
                        + "      <enabled>true</enabled>\n"
                        + "      <scope>ALL</scope>\n"
                        + "      <minSeverity>HIGH</minSeverity>\n"
                        + "      <notifyAuth>false</notifyAuth>\n"
                        + "      <notifySecurity>true</notifySecurity>\n"
                        + "      <notifyAnomalies>false</notifyAnomalies>\n"
                        + "    </io.jenkins.plugins.auditlogger.WebhookEndpoint>\n"
                        + "  </webhookEndpoints>\n"
                        + "</io.jenkins.plugins.auditlogger.AuditLoggerConfiguration>\n",
                StandardCharsets.UTF_8);

        AuditLoggerConfiguration migrated = new AuditLoggerConfiguration();
        assertFalse(migrated.isAnyAnomalyRuleEnabled(),
                "Removed unimplemented anomaly toggles must not falsely activate anomaly rules");
        assertEquals(1, migrated.getWebhookEndpoints().size(),
                "Nested WebhookEndpoint with removed notify* tags should deserialize cleanly");
        assertEquals("Legacy Hook", migrated.getWebhookEndpoints().get(0).getName());

        OldDataMonitor monitor = ExtensionList.lookupSingleton(OldDataMonitor.class);
        OldDataMonitor.VersionRange range = monitor.getData().get(migrated);
        assertNull(range, () -> "Removed legacy fields triggered OldDataMonitor: " + monitor.getData());
    }

    @Test
    void maskEmailAddressesPreservedAndCreditCardsMaskedWhenMaskTokensDisabled(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        assertNotNull(config);

        config.setMaskTokens(false);
        config.setMaskCreditCards(true);
        config.setMaskEmailAddresses(true);

        // Saving UI JSON where maskEmailAddresses is omitted must preserve existing maskEmailAddresses setting
        JSONObject partialUiJson = new JSONObject();
        partialUiJson.put("maskTokens", false);
        partialUiJson.put("maskCreditCards", true);
        assertTrue(config.configure((org.kohsuke.stapler.StaplerRequest2) null, partialUiJson));
        assertTrue(config.isMaskEmailAddresses(),
                "Omitted maskEmailAddresses checkbox in form JSON must not reset existing setting to false");
        assertFalse(config.isMaskTokens());
        assertTrue(config.isMaskCreditCards());

        AuditLogEntry entry = new AuditLogEntry(
                "alice",
                "SYSTEM_CONFIG_CHANGED",
                "billing",
                "password=KeepRawWhenTokensOff card 4111-2222-3333-4444 email alice@example.com");
        AuditLogStorage.getInstance().addEntry(entry);

        String details = entry.getDetails();
        assertTrue(details.contains("KeepRawWhenTokensOff"),
                "Passwords/tokens should remain unmasked when maskTokens is false");
        assertFalse(details.contains("4111-2222-3333-4444"),
                "Credit card numbers must still be masked when maskTokens=false and maskCreditCards=true");
        assertTrue(details.contains("[MASKED CARD]"));
        assertFalse(details.contains("alice@example.com"),
                "Email addresses must still be masked when maskTokens=false and maskEmailAddresses=true");
        assertTrue(details.contains("a****@example.com"));
    }

    @Test
    void emailNormalizationAndNestedAnomalyJsonFilterFallback(JenkinsRule j) throws Exception {
        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        assertNotNull(config);

        // Clearing or whitespace-only emailEnvironmentIdentifier restores "AuditFlow" consistently
        config.setEmailEnvironmentIdentifier("  ");
        assertEquals("AuditFlow", config.getEmailEnvironmentIdentifier());
        config.save();
        AuditLoggerConfiguration reloadedBlankId = new AuditLoggerConfiguration();
        assertEquals("AuditFlow", reloadedBlankId.getEmailEnvironmentIdentifier());

        // Signature normalizes EOLs and whitespace while keeping blank signatures empty
        config.setEmailSignature("  Platform SecOps\r\nOn-Call  ");
        assertEquals("Platform SecOps\nOn-Call", config.getEmailSignature());
        config.setEmailSignature("  \r\n  ");
        assertEquals("", config.getEmailSignature());

        // Nested anomalyConfig containing only enableCriticalEmailAlerts and emailAlertFilter is honored
        JSONObject anomalyBlock = new JSONObject();
        anomalyBlock.put("enableCriticalEmailAlerts", true);
        anomalyBlock.put("emailAlertFilter", "SCRIPT_CONSOLE_ACCESS");

        JSONObject rootJson = new JSONObject();
        rootJson.put("enableAnomalyDetection", anomalyBlock);
        rootJson.put("enableEmailAlerts", true);
        assertTrue(config.configure((org.kohsuke.stapler.StaplerRequest2) null, rootJson));
        assertTrue(config.isEnableEmailAlerts());
        assertTrue(config.isEnableCriticalEmailAlerts());
        assertEquals("SCRIPT_CONSOLE_ACCESS", config.getEmailAlertFilter());
    }

    private static JSONObject findOption(JSONArray options, String id) {
        for (int index = 0; index < options.size(); index++) {
            JSONObject option = options.getJSONObject(index);
            if (id.equals(option.getString("id"))) {
                return option;
            }
        }
        throw new AssertionError("Missing time zone option: " + id);
    }
}
