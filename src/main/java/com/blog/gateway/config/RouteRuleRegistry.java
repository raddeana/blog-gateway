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

    /** Ordered route security rules (first match wins). */
    private final List<GatewayProps.RouteRule> rules;

    /** Ant-style path matcher shared across lookups. */
    private final AntPathMatcher matcher = new AntPathMatcher();

    /** Whether the security filter chain is enabled ({@code gateway.security.enabled}). */
    private final boolean securityEnabled;

    /**
     * Build the registry from the bound {@code gateway.route-rules} list.
     *
     * @param props bound gateway properties
     */
    public RouteRuleRegistry(GatewayProps props) {
        this.rules = props.routeRules() == null ? List.of() : new ArrayList<>(props.routeRules());
        this.securityEnabled = props.security() != null && props.security().enabled();
    }

    /**
     * Find the first rule whose pattern matches the given path.
     *
     * @param path request path
     * @return the matching {@link GatewayProps.RouteRule}, or {@code null} if none matches
     */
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

    /**
     * @return {@code true} if security filters are enabled
     */
    public boolean securityEnabled() {
        return securityEnabled;
    }
}
