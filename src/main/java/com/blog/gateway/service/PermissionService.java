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
    private final boolean securityEnabled;

    public PermissionService(RouteRuleRegistry registry, GatewayProps props) {
        this.registry = registry;
        this.securityEnabled = props.security() != null && props.security().enabled();
    }

    public boolean securityEnabled() {
        return securityEnabled;
    }

    public GatewayProps.RouteRule ruleForPath(String path) {
        return registry.get(path);
    }

    public String requiredPermission(String path) {
        GatewayProps.RouteRule r = registry.get(path);
        return r == null ? null : r.requiredPermission();
    }

    public boolean routeRequiresSecondary(String path) {
        GatewayProps.RouteRule r = registry.get(path);
        return r != null && r.secondary();
    }

    public boolean routeEncrypts(String path) {
        GatewayProps.RouteRule r = registry.get(path);
        return r != null && r.encrypt();
    }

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
