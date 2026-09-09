package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.security.NonceStore;
import org.springframework.core.Ordered;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.util.Set;

/**
 * Anti-replay filter: each non-safe request must carry a fresh {@code X-Nonce}
 * and {@code X-Timestamp}; the timestamp must be within the configured skew and
 * the nonce must be globally unique within its TTL (Redis {@code SET NX EX}).
 */
@Component
public class AntiReplayFilter implements WebFilter, Ordered {

    /** HTTP methods exempt from nonce/timestamp checks. */
    private static final Set<HttpMethod> SAFE = Set.of(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.OPTIONS);

    /** Whether the security filter chain is enabled. */
    private final boolean enabled;

    /** Allowed timestamp clock skew in seconds. */
    private final long skewSeconds;

    /** How long a nonce is remembered (replay window) in seconds. */
    private final long nonceTtlSeconds;

    private final NonceStore nonceStore;
    private final FilterResponses filterResponses;

    /**
     * @param props           bound gateway properties
     * @param nonceStore      Redis-backed nonce store for replay detection
     * @param filterResponses helper for writing standardized rejection responses
     */
    public AntiReplayFilter(GatewayProps props, NonceStore nonceStore, FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        this.skewSeconds = props.security() == null ? 300 : props.security().replayTimestampSkewSeconds();
        this.nonceTtlSeconds = props.security() == null ? 600 : props.security().nonceTtlSeconds();
        this.nonceStore = nonceStore;
        this.filterResponses = filterResponses;
    }

    /**
     * Reject replayed or stale requests: require a fresh nonce and a timestamp
     * within the configured skew, then atomically claim the nonce in Redis.
     *
     * @param exchange the current server exchange
     * @param chain    the remaining filter chain
     * @return completion signal; rejects with {@link ResultCode#REPLAY_DETECTED}
     *         on missing/invalid headers, stale timestamp, or a reused nonce
     */
    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (!enabled) {
            return chain.filter(exchange);
        }
        HttpMethod method = exchange.getRequest().getMethod();
        if (method == null || SAFE.contains(method)) {
            return chain.filter(exchange);
        }
        String nonce = exchange.getRequest().getHeaders().getFirst(SecurityHeaders.X_NONCE);
        String tsStr = exchange.getRequest().getHeaders().getFirst(SecurityHeaders.X_TIMESTAMP);
        if (nonce == null || nonce.isBlank() || tsStr == null || tsStr.isBlank()) {
            return filterResponses.reject(exchange, ResultCode.REPLAY_DETECTED,
                    "missing X-Nonce or X-Timestamp");
        }
        long ts;
        try {
            ts = Long.parseLong(tsStr);
        } catch (NumberFormatException e) {
            return filterResponses.reject(exchange, ResultCode.REPLAY_DETECTED,
                    "invalid X-Timestamp");
        }
        long now = System.currentTimeMillis();
        long skewMs = skewSeconds * 1000L;
        if (Math.abs(now - ts) > skewMs) {
            return filterResponses.reject(exchange, ResultCode.REPLAY_DETECTED,
                    "timestamp out of allowed window");
        }
        return nonceStore.checkAndMark(nonce, nonceTtlSeconds)
                .flatMap(fresh -> {
                    if (!fresh) {
                        return filterResponses.reject(exchange, ResultCode.REPLAY_DETECTED,
                                "nonce already used (replay)");
                    }
                    return chain.filter(exchange);
                });
    }

    /** @return order {@code -120}: after CSRF, before JWT auth. */
    @Override
    public int getOrder() {
        return -120;
    }
}
