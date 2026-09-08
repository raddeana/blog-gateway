package com.blog.gateway.config;

import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;

import java.util.ArrayList;
import java.util.List;

/**
 * In-memory registry mapping Ant-style path patterns to {@link GatewayProps.RouteRule}s.
 * Rules are evaluated in declared order; the first matching pattern wins, so list more
 * specific patterns (e.g. {@code /api/blog/admin/**}) before broader ones.
 */
@Component
public class RouteRuleRegistry {

    private final List<GatewayProps.RouteRule> rules;
    private final AntPathMatcher matcher = new AntPathMatcher();
    private final boolean securityEnabled;

    public RouteRuleRegistry(GatewayProps props) {
        this.rules = props.routeRules() == null ? List.of() : new ArrayList<>(props.routeRules());
        this.securityEnabled = props.security() != null && props.security().enabled();
    }

    public GatewayProps.RouteRule get(String path) {
        if (path == null) {
            return null;
        }
        for (GatewayProps.RouteRule r : rules) {
            if (r.pattern() != null && matcher.match(r.pattern(), path)) {
                return r;
            }
        }
        return null;
    }

    public boolean securityEnabled() {
        return securityEnabled;
    }
}
