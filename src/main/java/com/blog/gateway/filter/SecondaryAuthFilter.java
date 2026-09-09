package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.service.PermissionService;
import com.blog.gateway.service.SecondaryAuthService;
import org.springframework.core.Ordered;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Secondary (step-up) authentication for sensitive routes.
 *
 * <p>Routes whose rule sets {@code secondary:true} require a valid short-lived
 * {@code X-Secondary-Token} (obtained from {@code /auth/secondary}) whose subject
 * matches the authenticated user.
 */
@Component
public class SecondaryAuthFilter implements WebFilter, Ordered {

    /** Whether the security filter chain is enabled. */
    private final boolean enabled;

    private final PermissionService permissionService;
    private final SecondaryAuthService secondaryAuthService;
    private final FilterResponses filterResponses;

    /**
     * @param props                bound gateway properties
     * @param permissionService    route-rule lookup (secondary flag)
     * @param secondaryAuthService validates the secondary token
     * @param filterResponses      helper for writing standardized rejection responses
     */
    public SecondaryAuthFilter(GatewayProps props, PermissionService permissionService,
                               SecondaryAuthService secondaryAuthService,
                               FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        this.permissionService = permissionService;
        this.secondaryAuthService = secondaryAuthService;
        this.filterResponses = filterResponses;
    }

    /**
     * Enforce step-up authentication on secondary-protected routes: require a valid
     * {@code X-Secondary-Token} whose subject matches the authenticated user.
     *
     * @param exchange the current server exchange
     * @param chain    the remaining filter chain
     * @return completion signal; rejects with {@link ResultCode#SECONDARY_AUTH_REQUIRED}
     *         when the token is missing/invalid or bound to a different user
     */
    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (!enabled) {
            return chain.filter(exchange);
        }
        String path = exchange.getRequest().getURI().getPath();
        if (!permissionService.routeRequiresSecondary(path)) {
            return chain.filter(exchange);
        }
        Object uidObj = exchange.getAttributes().get(SecurityHeaders.ATTR_USER_ID);
        String uid = uidObj instanceof String s ? s : null;
        if (uid == null) {
            return filterResponses.reject(exchange, ResultCode.UNAUTHORIZED);
        }
        String token = exchange.getRequest().getHeaders().getFirst(SecurityHeaders.X_SECONDARY_TOKEN);
        String tokenUid = secondaryAuthService.verify(token);
        if (tokenUid == null) {
            return filterResponses.reject(exchange, ResultCode.SECONDARY_AUTH_REQUIRED,
                    "valid X-Secondary-Token required");
        }
        if (!uid.equals(tokenUid)) {
            return filterResponses.reject(exchange, ResultCode.SECONDARY_AUTH_REQUIRED,
                    "secondary token subject mismatch");
        }
        return chain.filter(exchange);
    }

    /** @return order {@code -10}: last in the security chain, just before forwarding. */
    @Override
    public int getOrder() {
        return -10;
    }
}
