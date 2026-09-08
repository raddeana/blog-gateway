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

    private final boolean enabled;
    private final boolean rateLimitEnabled;
    private final int windowSeconds;
    private final int maxRequests;
    private final RateLimiter rateLimiter;
    private final FilterResponses filterResponses;

    public RateLimitFilter(GatewayProps props, RateLimiter rateLimiter, FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        GatewayProps.Security.RateLimit rl = props.security() == null ? null : props.security().rateLimit();
        this.rateLimitEnabled = rl != null && rl.enabled();
        this.windowSeconds = rl == null ? 60 : rl.windowSeconds();
        this.maxRequests = rl == null ? 120 : rl.maxRequests();
        this.rateLimiter = rateLimiter;
        this.filterResponses = filterResponses;
    }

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

    @Override
    public int getOrder() {
        return -40;
    }
}
