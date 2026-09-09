package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.security.RateLimiter;
import org.springframework.core.Ordered;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.net.InetSocketAddress;

/**
 * Fixed-window rate limiter (per authenticated user, else per client IP).
 */
@Component
public class RateLimitFilter implements WebFilter, Ordered {

    /** Whether the security filter chain is enabled. */
    private final boolean enabled;

    /** Whether rate limiting specifically is enabled. */
    private final boolean rateLimitEnabled;

    /** Rate-limit window length in seconds. */
    private final int windowSeconds;

    /** Maximum requests allowed per identity per window. */
    private final int maxRequests;

    private final RateLimiter rateLimiter;
    private final FilterResponses filterResponses;

    /**
     * @param props           bound gateway properties
     * @param rateLimiter     Redis Lua fixed-window limiter
     * @param filterResponses helper for writing standardized rejection responses
     */
    public RateLimitFilter(GatewayProps props, RateLimiter rateLimiter, FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        GatewayProps.Security.RateLimit rl = props.security() == null ? null : props.security().rateLimit();
        this.rateLimitEnabled = rl != null && rl.enabled();
        this.windowSeconds = rl == null ? 60 : rl.windowSeconds();
        this.maxRequests = rl == null ? 120 : rl.maxRequests();
        this.rateLimiter = rateLimiter;
        this.filterResponses = filterResponses;
    }

    /**
     * Apply a fixed-window rate limit per authenticated user (or per client IP for
     * anonymous traffic).
     *
     * @param exchange the current server exchange
     * @param chain    the remaining filter chain
     * @return completion signal; rejects with {@link ResultCode#TOO_MANY_REQUESTS}
     *         when the window quota is exhausted
     */
    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (!enabled || !rateLimitEnabled) {
            return chain.filter(exchange);
        }
        String key = bucketKey(exchange);
        return rateLimiter.allow("gw:rl:" + key, windowSeconds, maxRequests)
                .flatMap(allowed -> {
                    if (!allowed) {
                        return filterResponses.reject(exchange, ResultCode.TOO_MANY_REQUESTS,
                                "rate limit exceeded: " + maxRequests + " / " + windowSeconds + "s");
                    }
                    return chain.filter(exchange);
                });
    }

    /**
     * Determine the rate-limit bucket identity: authenticated user id if present,
     * otherwise the first {@code X-Forwarded-For} address or the remote IP.
     *
     * @param exchange the current exchange
     * @return a bucket key such as {@code u:<uid>} or {@code ip:<address>}
     */
    private String bucketKey(ServerWebExchange exchange) {
        Object uid = exchange.getAttributes().get(SecurityHeaders.ATTR_USER_ID);
        if (uid instanceof String s && !s.isBlank()) {
            return "u:" + s;
        }
        // fall back to client IP (X-Forwarded-For first, else remote address)
        String xff = exchange.getRequest().getHeaders().getFirst("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return "ip:" + xff.split(",")[0].trim();
        }
        InetSocketAddress remote = exchange.getRequest().getRemoteAddress();
        return "ip:" + (remote == null ? "unknown" : remote.getAddress().getHostAddress());
    }

    /** @return order {@code -40}: after anti-tamper, before permission checks. */
    @Override
    public int getOrder() {
        return -40;
    }
}
