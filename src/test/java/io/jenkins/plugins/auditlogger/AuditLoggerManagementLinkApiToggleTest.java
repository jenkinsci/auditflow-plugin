package io.jenkins.plugins.auditlogger;

import hudson.PluginWrapper;
import jenkins.model.Jenkins;
import org.htmlunit.Page;
import org.htmlunit.html.HtmlElement;
import org.htmlunit.html.HtmlPage;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@WithJenkins
class AuditLoggerManagementLinkApiToggleTest {

    @Test
    void apiEndpointIsEnabledByDefault(JenkinsRule j) throws Exception {
        JenkinsRule.WebClient webClient = j.createWebClient();
        Page page = webClient.goTo("manage/auditflow-logs/api", "application/json");

        assertEquals(200, page.getWebResponse().getStatusCode());
        assertNotNull(page.getWebResponse().getContentAsString());
    }

    @Test
    void whatsNewBannerUsesInstalledPluginVersionAndRendersUpdatedCopy(JenkinsRule j) throws Exception {
        j.jenkins.setSecurityRealm(j.createDummySecurityRealm());
        j.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                .grant(Jenkins.ADMINISTER).everywhere().to("secadmin"));

        PluginWrapper plugin = j.jenkins.getPluginManager().getPlugin("auditflow");
        assertNotNull(plugin, "AuditFlow plugin wrapper should be registered");
        String expectedVersion = plugin.getVersion().trim();

        AuditLoggerManagementLink link = j.jenkins.getExtensionList(AuditLoggerManagementLink.class).get(0);
        assertEquals(expectedVersion, link.getPluginVersion());

        try (JenkinsRule.WebClient webClient = j.createWebClient()) {
            webClient.getOptions().setJavaScriptEnabled(false);
            webClient.getOptions().setCssEnabled(false);
            webClient.login("secadmin", "secadmin");

            HtmlPage page = webClient.goTo("manage/auditflow-logs");
            HtmlElement container = page.getHtmlElementById("auditContainer");
            assertEquals("auditflow-onboarded-" + expectedVersion + "-secadmin",
                    container.getAttribute("data-onboarding-storage-key"));

            HtmlElement banner = page.getHtmlElementById("onboardingBanner");
            String bannerText = banner.asNormalizedText();
            assertTrue(bannerText.contains("Customizable non-blocking email alerts"));
            assertTrue(bannerText.contains("daily rollover with size-based splitting"));
        }
    }
}