package com.blog.gateway.service;

import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.config.RouteRuleRegistry;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;

import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link PermissionService}: permission evaluation and
 * route-rule lookups.
 */
@ExtendWith(MockitoExtension.class)
class PermissionServiceTest {

    @Mock
    private RouteRuleRegistry registry;

    private PermissionService permissionService;

    @BeforeEach
    void setUp() {
        GatewayProps.Security security = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        GatewayProps props = new GatewayProps(null, security, List.of());
        permissionService = new PermissionService(registry, props);
    }

    @Test
    void hasPermission_shouldReturnTrueWhenRequiredIsNull() {
        Assertions.assertTrue(permissionService.hasPermission(List.of("blog:read"), null));
    }

    @Test
    void hasPermission_shouldReturnTrueWhenRequiredIsBlank() {
        Assertions.assertTrue(permissionService.hasPermission(List.of("blog:read"), "  "));
    }

    @Test
    void hasPermission_shouldReturnFalseWhenUserPermsNull() {
        Assertions.assertFalse(permissionService.hasPermission(null, "blog:read"));
    }

    @Test
    void hasPermission_shouldReturnFalseWhenUserPermsEmpty() {
        Assertions.assertFalse(permissionService.hasPermission(List.of(), "blog:read"));
    }

    @Test
    void hasPermission_shouldReturnTrueWhenUserHoldsPerm() {
        Assertions.assertTrue(permissionService.hasPermission(List.of("blog:read", "blog:manage"), "blog:manage"));
    }

    @Test
    void hasPermission_shouldReturnFalseWhenUserLacksPerm() {
        Assertions.assertFalse(permissionService.hasPermission(List.of("blog:read"), "blog:manage"));
    }

    @Test
    void requiredPermission_shouldReturnNullWhenNoRule() {
        when(registry.get("/api/other")).thenReturn(null);
        Assertions.assertNull(permissionService.requiredPermission("/api/other"));
    }

    @Test
    void requiredPermission_shouldReturnValueFromRule() {
        GatewayProps.RouteRule rule = new GatewayProps.RouteRule("/api/blog/**", "blog:read", false, false);
        when(registry.get("/api/blog/list")).thenReturn(rule);
        Assertions.assertEquals("blog:read", permissionService.requiredPermission("/api/blog/list"));
    }

    @Test
    void routeRequiresSecondary_shouldReflectRule() {
        GatewayProps.RouteRule rule = new GatewayProps.RouteRule("/api/blog/admin/**", "blog:manage", true, true);
        when(registry.get("/api/blog/admin/posts")).thenReturn(rule);
        Assertions.assertTrue(permissionService.routeRequiresSecondary("/api/blog/admin/posts"));
        Assertions.assertTrue(permissionService.routeEncrypts("/api/blog/admin/posts"));
    }

    @Test
    void routeRequiresSecondary_shouldReturnFalseWhenNoRule() {
        when(registry.get("/x")).thenReturn(null);
        Assertions.assertFalse(permissionService.routeRequiresSecondary("/x"));
        Assertions.assertFalse(permissionService.routeEncrypts("/x"));
    }

    @Test
    void securityEnabled_shouldReturnTrue() {
        Assertions.assertTrue(permissionService.securityEnabled());
    }
}
