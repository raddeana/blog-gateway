package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.service.PermissionService;
import org.springframework.core.Ordered;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.util.List;

/**
 * Request permission validation: matches the request path against route rules and
 * ensures the caller's permissions (from JWT) include the required permission.
 */
@Component
public class PermissionFilter implements WebFilter, Ordered {

    /** Whether the security filter chain is enabled. */
    private final boolean enabled;

    private final PermissionService permissionService;
    private final FilterResponses filterResponses;

    /**
     * @param props             bound gateway properties
     * @param permissionService route-rule / permission matching helper
     * @param filterResponses   helper for writing standardized rejection responses
     */
    public PermissionFilter(GatewayProps props, PermissionService permissionService,
                            FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        this.permissionService = permissionService;
        this.filterResponses = filterResponses;
    }

    /**
     * Enforce route-level authorization: if the matched route requires a permission,
     * ensure the caller's JWT permissions include it.
     *
     * @param exchange the current server exchange
     * @param chain    the remaining filter chain
     * @return completion signal; rejects with {@link ResultCode#NO_PERMISSION} when
     *         the required permission is absent
     */
    @Override
    @SuppressWarnings("unchecked")
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (!enabled) {
            return chain.filter(exchange);
        }
        String path = exchange.getRequest().getURI().getPath();
        String required = permissionService.requiredPermission(path);
        if (required == null || required.isBlank()) {
            return chain.filter(exchange); // no permission requirement
        }
        Object permsObj = exchange.getAttributes().get(SecurityHeaders.ATTR_PERMS);
        List<String> perms = permsObj instanceof List ? (List<String>) permsObj : List.of();
        if (!permissionService.hasPermission(perms, required)) {
            return filterResponses.reject(exchange, ResultCode.NO_PERMISSION,
                    "missing permission: " + required);
        }
        return chain.filter(exchange);
    }

    /** @return order {@code -20}: after rate-limit, before secondary-auth. */
    @Override
    public int getOrder() {
        return -20;
    }
}
