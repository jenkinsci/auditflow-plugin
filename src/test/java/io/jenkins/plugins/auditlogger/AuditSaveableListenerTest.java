package io.jenkins.plugins.auditlogger;

import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.domains.Domain;
import com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl;
import hudson.model.FreeStyleProject;
import hudson.model.Saveable;
import hudson.model.User;
import hudson.slaves.DumbSlave;
import hudson.slaves.JNLPLauncher;
import hudson.slaves.RetentionStrategy;
import io.jenkins.plugins.thememanager.ThemeUserProperty;
import org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl;
import hudson.util.Secret;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import jakarta.servlet.http.HttpServletRequest;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

@WithJenkins
class AuditSaveableListenerTest {

    private AuditSaveableListener listener;

    // Static inner classes designed so getClass().getName() matches isRuntimeBuildSaveable filters
    public static class WorkflowRunSaveable implements Saveable { @Override public void save() {} }
    public static class MatrixRunSaveable implements Saveable { @Override public void save() {} }
    public static class FingerprintSaveable implements Saveable { @Override public void save() {} }
    public static class FlowNodeSaveable implements Saveable { @Override public void save() {} }
    public static class PipelineTestSaveable implements Saveable { @Override public void save() {} }
    public static class ActionSaveable implements Saveable { @Override public void save() {} }

    @BeforeEach
    void setUp() throws Exception {
        listener = new AuditSaveableListener();
        RequestHolder.clear();
        SecurityContextHolder.clearContext();
        AuditLogStorage.clearInstance();
        AuditLogStorage storage = AuditLogStorage.getInstance();
        storage.initialize();

        // End/bypass startup grace period for precise test assertions
        Field startupTimeField = StartupPhaseManager.class.getDeclaredField("startupTime");
        startupTimeField.setAccessible(true);
        startupTimeField.set(null, 1L);
        StartupPhaseManager.resetRecentLogsForTests();
        clearCredentialCaches();
    }

    @AfterEach
    void tearDown() throws Exception {
        RequestHolder.clear();
        SecurityContextHolder.clearContext();
        try {
            AuditLogStorage.getInstance().shutdown();
        } catch (RuntimeException ignored) {
            // Best-effort cleanup
        }
        AuditLogStorage.clearInstance();
        StartupPhaseManager.resetRecentLogsForTests();
        clearCredentialCaches();
    }

    private static void clearCredentialCaches() throws Exception {
        Field cacheField = AuditSaveableListener.class.getDeclaredField("credentialCache");
        cacheField.setAccessible(true);
        ((Map<?, ?>) cacheField.get(null)).clear();

        Field hashCacheField = AuditSaveableListener.class.getDeclaredField("credentialHashCache");
        hashCacheField.setAccessible(true);
        ((Map<?, ?>) hashCacheField.get(null)).clear();
    }

    @Test
    void testRuntimeBuildSaveableSuppression(JenkinsRule j) {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableSystemConfigEvents(true);

        int initialCount = AuditLogStorage.getInstance().getAllEntries().size();

        Saveable[] runtimeBuildSaveables = {
                new WorkflowRunSaveable(),
                new MatrixRunSaveable(),
                new FingerprintSaveable(),
                new FlowNodeSaveable(),
                new PipelineTestSaveable(),
                new ActionSaveable()
        };

        for (Saveable s : runtimeBuildSaveables) {
            listener.onChange(s, null);
        }

        assertEquals(initialCount, AuditLogStorage.getInstance().getAllEntries().size(),
                "Runtime build saveables must be suppressed from global audit logs");
    }

    @Test
    void testUserThemePreferenceSaveSuppression(JenkinsRule j) {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableSystemConfigEvents(true);

        int initialCount = AuditLogStorage.getInstance().getAllEntries().size();

        ThemeUserProperty themeSaveable = new ThemeUserProperty();
        listener.onChange(themeSaveable, null);

        assertEquals(initialCount, AuditLogStorage.getInstance().getAllEntries().size(),
                "User theme preference saves must be suppressed");
    }

    @Test
    void testNodeSaveSuppression(JenkinsRule j) throws Exception {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableSystemConfigEvents(true);

        DumbSlave node = new DumbSlave("saveable-node", "dummy", "/tmp", "1",
                hudson.model.Node.Mode.NORMAL, "", new JNLPLauncher(), RetentionStrategy.NOOP, Collections.emptyList());

        listener.onChange(node, null);

        List<AuditLogEntry> globalEntries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "GLOBAL_CONFIG_UPDATED".equals(e.getAction()))
                .toList();

        assertTrue(globalEntries.isEmpty(), "Node saveables must be ignored by AuditSaveableListener");
    }

    @Test
    void testJobConfigUpdatedAudited(JenkinsRule j) throws Exception {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableJobConfigEvents(true);

        FreeStyleProject project = j.createFreeStyleProject("demo-audit-job");
        listener.onChange(project, null);

        List<AuditLogEntry> entries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "JOB_CONFIG_UPDATED".equals(e.getAction()))
                .toList();

        assertEquals(1, entries.size());
        assertEquals("JOB_CONFIG_UPDATED", entries.get(0).getAction());
        assertEquals("demo-audit-job", entries.get(0).getTarget());
        assertEquals("admin", entries.get(0).getUsername());
    }

    @Test
    void testJobConfigUpdatedDisabled(JenkinsRule j) throws Exception {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableJobConfigEvents(false);

        FreeStyleProject project = j.createFreeStyleProject("disabled-audit-job");
        listener.onChange(project, null);

        List<AuditLogEntry> entries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "JOB_CONFIG_UPDATED".equals(e.getAction()))
                .toList();

        assertTrue(entries.isEmpty(), "Job config events should be suppressed when feature toggle is false");
    }

    @Test
    void testUserConfigUpdatedAudited(JenkinsRule j) {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableSystemConfigEvents(true);

        User user = User.getById("test-user-profile", true);
        listener.onChange(user, null);

        List<AuditLogEntry> entries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "USER_CONFIG_UPDATED".equals(e.getAction()))
                .toList();

        assertEquals(1, entries.size());
        assertEquals("USER_CONFIG_UPDATED", entries.get(0).getAction());
        assertEquals("test-user-profile", entries.get(0).getTarget());
        assertEquals("admin", entries.get(0).getUsername());
    }

    @Test
    void testGlobalConfigUpdatedAudited(JenkinsRule j) {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableSystemConfigEvents(true);

        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        listener.onChange(config, null);

        List<AuditLogEntry> entries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "GLOBAL_CONFIG_UPDATED".equals(e.getAction()))
                .toList();

        assertEquals(1, entries.size());
        assertEquals("GLOBAL_CONFIG_UPDATED", entries.get(0).getAction());
        assertEquals("AuditLoggerConfiguration", entries.get(0).getTarget());
        assertEquals("admin", entries.get(0).getUsername());
        assertEquals("MEDIUM", entries.get(0).getSeverity());
    }

    @Test
    void testGlobalConfigUpdatedDisabled(JenkinsRule j) {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableSystemConfigEvents(false);

        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        listener.onChange(config, null);

        List<AuditLogEntry> entries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "GLOBAL_CONFIG_UPDATED".equals(e.getAction()))
                .toList();

        assertTrue(entries.isEmpty(), "Global system config events should be suppressed when feature toggle is false");
    }

    @Test
    void testResourceDomainConfigAuditedAsGlobalConfigNotSecurityConfig(JenkinsRule j) {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableSystemConfigEvents(true);

        jenkins.security.ResourceDomainConfiguration resDomainConfig = jenkins.security.ResourceDomainConfiguration.get();
        listener.onChange(resDomainConfig, null);

        List<AuditLogEntry> secEntries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "SECURITY_CONFIG_UPDATED".equals(e.getAction()))
                .toList();
        assertTrue(secEntries.isEmpty(), "ResourceDomainConfiguration must not be logged as SECURITY_CONFIG_UPDATED");

        List<AuditLogEntry> globalEntries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "GLOBAL_CONFIG_UPDATED".equals(e.getAction()) && "ResourceDomainConfiguration".equals(e.getTarget()))
                .toList();
        assertEquals(1, globalEntries.size(), "ResourceDomainConfiguration should be logged as GLOBAL_CONFIG_UPDATED");
        assertEquals("MEDIUM", globalEntries.get(0).getSeverity());
    }

    @Test
    void testSystemConfigSuppressedDuringConfigureRequest(JenkinsRule j) {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableSystemConfigEvents(true);

        HttpServletRequest req = (HttpServletRequest) Proxy.newProxyInstance(
                HttpServletRequest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, method, args) -> {
                    if ("getRequestURI".equals(method.getName())) return "/manage/configure";
                    if ("getRemoteUser".equals(method.getName())) return "admin";
                    return null;
                });
        RequestHolder.set(req);

        int initialCount = AuditLogStorage.getInstance().getAllEntries().size();
        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        listener.onChange(config, null);

        assertEquals(initialCount, AuditLogStorage.getInstance().getAllEntries().size(),
                "System configuration saves must be suppressed during /manage/configure request");
    }

    @Test
    void testNonRealUserSuppressed(JenkinsRule j) {
        AuditLoggerConfiguration.get().setEnableSystemConfigEvents(true);
        int initialCount = AuditLogStorage.getInstance().getAllEntries().size();
        String[] nonRealUsers = {"SYSTEM", "anonymous", "anonymousUser"};

        for (String user : nonRealUsers) {
            RequestHolder.clear();
            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken(user, "credentials"));

            AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
            listener.onChange(config, null);
        }

        assertEquals(initialCount, AuditLogStorage.getInstance().getAllEntries().size(),
                "Non-real user background saves must be suppressed");
    }

    @Test
    void testDeduplication(JenkinsRule j) {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableSystemConfigEvents(true);

        AuditLoggerConfiguration config = AuditLoggerConfiguration.get();
        listener.onChange(config, null);
        listener.onChange(config, null);

        List<AuditLogEntry> entries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "GLOBAL_CONFIG_UPDATED".equals(e.getAction()))
                .toList();

        assertEquals(1, entries.size(), "Rapid duplicate save calls must be deduplicated");
    }

    @Test
    void testStaticHelpersWithNullAndVariousInputs() {
        assertDoesNotThrow(() -> listener.onChange(null, null));

        Method[] methods = AuditSaveableListener.class.getDeclaredMethods();
        for (Method method : methods) {
            if ("isRuntimeBuildSaveable".equals(method.getName())) {
                method.setAccessible(true);
                assertDoesNotThrow(() -> assertFalse((Boolean) method.invoke(null, (Object) null)));
                assertDoesNotThrow(() -> assertTrue((Boolean) method.invoke(null, new WorkflowRunSaveable())));
            }
            if ("isUserThemePreferenceSave".equals(method.getName())) {
                method.setAccessible(true);
                assertDoesNotThrow(() -> assertFalse((Boolean) method.invoke(null, (Object) null)));
                assertDoesNotThrow(() -> assertTrue((Boolean) method.invoke(null, new ThemeUserProperty())));
            }
            if ("isCredentialStore".equals(method.getName())) {
                method.setAccessible(true);
                assertDoesNotThrow(() -> assertFalse((Boolean) method.invoke(null, (Object) null)));
            }
        }
    }

    @Test
    void testOnlyModifiedCredentialIsLoggedWhenSingleCredentialUpdated(JenkinsRule j) throws Exception {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableCredentialEvents(true);

        SystemCredentialsProvider provider = SystemCredentialsProvider.getInstance();
        List<Credentials> creds = new ArrayList<>();
        creds.add(new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "cred-alpha", "Alpha cred", "user1", "pass1"));
        creds.add(new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "cred-beta", "Beta cred", "user2", "pass2"));
        creds.add(new StringCredentialsImpl(
                CredentialsScope.GLOBAL, "cred-gamma", "Gamma secret", Secret.fromString("secret-token-1")));
        creds.add(new org.jenkinsci.plugins.plaincredentials.impl.FileCredentialsImpl(
                CredentialsScope.GLOBAL, "cred-file", "Secret file", "key.txt",
                com.cloudbees.plugins.credentials.SecretBytes.fromBytes("file-data".getBytes(java.nio.charset.StandardCharsets.UTF_8))));

        provider.getDomainCredentialsMap().put(Domain.global(), creds);
        AuditSaveableListener.primeCredentialSnapshot(provider);

        // Saving without modifying any credential should produce zero update logs
        listener.onChange(provider, null);
        List<AuditLogEntry> noChangeEntries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "CREDENTIAL_UPDATED".equals(e.getAction()))
                .toList();
        assertTrue(noChangeEntries.isEmpty(), "Saving without changes must not log updates");

        // Now modify ONLY cred-beta (change password) while keeping all others intact
        List<Credentials> updatedList = new ArrayList<>(provider.getDomainCredentialsMap().get(Domain.global()));
        updatedList.set(1, new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "cred-beta", "Beta cred", "user2", "new-pass2"));
        provider.getDomainCredentialsMap().put(Domain.global(), updatedList);

        listener.onChange(provider, null);

        List<AuditLogEntry> updateEntries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "CREDENTIAL_UPDATED".equals(e.getAction()))
                .toList();
        assertEquals(1, updateEntries.size(), "Only the single modified credential should be logged as updated");
        assertEquals("cred-beta", updateEntries.get(0).getTarget());
        assertEquals("admin", updateEntries.get(0).getUsername());
        assertEquals("MEDIUM", updateEntries.get(0).getSeverity());
    }

    @Test
    void testCredentialCreatedAndDeletedLoggedIndividually(JenkinsRule j) throws Exception {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableCredentialEvents(true);

        SystemCredentialsProvider provider = SystemCredentialsProvider.getInstance();
        List<Credentials> creds = new ArrayList<>();
        creds.add(new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "cred-one", "First", "u1", "p1"));
        provider.getDomainCredentialsMap().put(Domain.global(), creds);
        AuditSaveableListener.primeCredentialSnapshot(provider);

        // Add a second credential
        List<Credentials> afterAdd = new ArrayList<>(creds);
        afterAdd.add(new StringCredentialsImpl(
                CredentialsScope.GLOBAL, "cred-two", "Second", Secret.fromString("val2")));
        provider.getDomainCredentialsMap().put(Domain.global(), afterAdd);
        listener.onChange(provider, null);

        List<AuditLogEntry> createdEntries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "CREDENTIAL_CREATED".equals(e.getAction()))
                .toList();
        assertEquals(1, createdEntries.size());
        assertEquals("cred-two", createdEntries.get(0).getTarget());

        // Delete cred-one
        List<Credentials> afterDelete = new ArrayList<>();
        afterDelete.add(afterAdd.get(1));
        provider.getDomainCredentialsMap().put(Domain.global(), afterDelete);
        listener.onChange(provider, null);

        List<AuditLogEntry> deletedEntries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "CREDENTIAL_DELETED".equals(e.getAction()))
                .toList();
        assertEquals(1, deletedEntries.size());
        assertEquals("cred-one", deletedEntries.get(0).getTarget());
    }

    @Test
    void testCredentialUpdateUriFallbackWhenNoPreviousHashes(JenkinsRule j) throws Exception {
        RequestHolder.setAuthenticatedUser("admin");
        AuditLoggerConfiguration.get().setEnableCredentialEvents(true);

        SystemCredentialsProvider provider = SystemCredentialsProvider.getInstance();
        List<Credentials> creds = new ArrayList<>();
        creds.add(new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "cred-a", "A", "u1", "p1"));
        creds.add(new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "cred-b", "B", "u2", "p2"));
        provider.getDomainCredentialsMap().put(Domain.global(), creds);

        // Populate only credentialCache with no hashes (simulating missing previous hashes)
        Field cacheField = AuditSaveableListener.class.getDeclaredField("credentialCache");
        cacheField.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, java.util.Set<String>> idCache = (Map<String, java.util.Set<String>>) cacheField.get(null);
        idCache.put("SystemCredentialsProvider", java.util.Set.of("cred-a", "cred-b"));

        HttpServletRequest req = (HttpServletRequest) Proxy.newProxyInstance(
                HttpServletRequest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, method, args) -> {
                    if ("getRequestURI".equals(method.getName())) {
                        return "/manage/credentials/store/system/domain/_/credential/cred-b/updateSubmit";
                    }
                    if ("getRemoteUser".equals(method.getName())) {
                        return "admin";
                    }
                    return null;
                });
        RequestHolder.set(req);

        listener.onChange(provider, null);

        List<AuditLogEntry> updateEntries = AuditLogStorage.getInstance().getAllEntries().stream()
                .filter(e -> "CREDENTIAL_UPDATED".equals(e.getAction()))
                .toList();
        assertEquals(1, updateEntries.size(), "URI fallback should isolate the targeted credential");
        assertEquals("cred-b", updateEntries.get(0).getTarget());
    }
}
