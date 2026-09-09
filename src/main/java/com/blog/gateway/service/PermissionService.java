package com.blog.gateway.service;

import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.config.RouteRuleRegistry;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * Permission / route-rule evaluation service used by the security filter chain.
 * Rules are matched by request path pattern (works in WebFilters, before routing).
 */
@Service
public class PermissionService {

    private final RouteRuleRegistry registry;

    /** Whether the security filter chain is enabled. */
    private final boolean securityEnabled;

    /**
     * @param registry route-rule registry for path lookups
     * @param props    bound gateway properties
     */
    public PermissionService(RouteRuleRegistry registry, GatewayProps props) {
        this.registry = registry;
        this.securityEnabled = props.security() != null && props.security().enabled();
    }

    /** @return {@code true} if security filters are enabled. */
    public boolean securityEnabled() {
        return securityEnabled;
    }

    /**
     * @param path request path
     * @return the matching route rule, or {@code null} if none
     */
    public GatewayProps.RouteRule ruleForPath(String path) {
        return registry.get(path);
    }

    /**
     * @param path request path
     * @return the permission code required by the route, or {@code null} if none
     */
    public String requiredPermission(String path) {
        GatewayProps.RouteRule r = registry.get(path);
        return r == null ? null : r.requiredPermission();
    }

    /**
     * @param path request path
     * @return {@code true} if the matched route requires step-up (secondary) auth
     */
    public boolean routeRequiresSecondary(String path) {
        GatewayProps.RouteRule r = registry.get(path);
        return r != null && r.secondary();
    }

    /**
     * @param path request path
     * @return {@code true} if the matched route requires an encrypted response
     */
    public boolean routeEncrypts(String path) {
        GatewayProps.RouteRule r = registry.get(path);
        return r != null && r.encrypt();
    }

    /**
     * Check whether the user's permissions satisfy a required permission.
     *
     * @param userPerms the user's permission codes (from JWT)
     * @param required  the permission code the route demands
     * @return {@code true} if nothing is required or the user holds the permission
     */
    public boolean hasPermission(List<String> userPerms, String required) {
        if (required == null || required.isBlank()) {
            return true; // route has no permission requirement
        }
        if (userPerms == null || userPerms.isEmpty()) {
            return false;
        }
        return userPerms.contains(required);
    }
}
