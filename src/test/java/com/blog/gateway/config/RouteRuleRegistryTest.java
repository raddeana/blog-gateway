package com.blog.gateway.config;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.List;

/**
 * Unit tests for {@link RouteRuleRegistry}: Ant-style path matching with
 * first-match-wins semantics.
 */
class RouteRuleRegistryTest {

    private static final GatewayProps.RouteRule ADMIN = new GatewayProps.RouteRule(
            "/api/blog/admin/**", "blog:manage", true, true);
    private static final GatewayProps.RouteRule BLOG = new GatewayProps.RouteRule(
            "/api/blog/**", "blog:read", false, false);
    private static final GatewayProps.RouteRule USER = new GatewayProps.RouteRule(
            "/api/user/**", "user:read", false, false);

    private RouteRuleRegistry registryWithRules() {
        GatewayProps.Security security = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        GatewayProps props = new GatewayProps(null, security, List.of(ADMIN, BLOG, USER));
        return new RouteRuleRegistry(props);
    }

    @Test
    void get_shouldReturnFirstMatchingRule() {
        RouteRuleRegistry registry = registryWithRules();
        // admin pattern is declared first and should win for admin paths
        Assertions.assertEquals(ADMIN, registry.get("/api/blog/admin/posts"));
    }

    @Test
    void get_shouldMatchBlogRuleForNonAdminBlogPaths() {
        RouteRuleRegistry registry = registryWithRules();
        Assertions.assertEquals(BLOG, registry.get("/api/blog/list"));
    }

    @Test
    void get_shouldMatchUserRule() {
        RouteRuleRegistry registry = registryWithRules();
        Assertions.assertEquals(USER, registry.get("/api/user/profile"));
    }

    @Test
    void get_shouldReturnNullWhenNoMatch() {
        RouteRuleRegistry registry = registryWithRules();
        Assertions.assertNull(registry.get("/api/other/thing"));
    }

    @Test
    void get_shouldReturnNullForNullPath() {
        RouteRuleRegistry registry = registryWithRules();
        Assertions.assertNull(registry.get(null));
    }

    @Test
    void get_shouldSkipRulesWithNullPattern() {
        GatewayProps.RouteRule nullPattern = new GatewayProps.RouteRule(null, "x", false, false);
        GatewayProps.Security security = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        GatewayProps props = new GatewayProps(null, security, List.of(nullPattern, BLOG));
        RouteRuleRegistry registry = new RouteRuleRegistry(props);

        Assertions.assertEquals(BLOG, registry.get("/api/blog/list"));
    }

    @Test
    void get_shouldReturnNullWhenRulesListIsNull() {
        GatewayProps.Security security = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        GatewayProps props = new GatewayProps(null, security, null);
        RouteRuleRegistry registry = new RouteRuleRegistry(props);

        Assertions.assertNull(registry.get("/api/blog/list"));
    }

    @Test
    void securityEnabled_shouldReflectConfig() {
        GatewayProps.Security secEnabled = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        RouteRuleRegistry enabled = new RouteRuleRegistry(
                new GatewayProps(null, secEnabled, List.of()));
        Assertions.assertTrue(enabled.securityEnabled());

        GatewayProps.Security secDisabled = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), false);
        RouteRuleRegistry disabled = new RouteRuleRegistry(
                new GatewayProps(null, secDisabled, List.of()));
        Assertions.assertFalse(disabled.securityEnabled());
    }
}
