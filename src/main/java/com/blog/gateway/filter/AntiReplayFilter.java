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

    private static final Set<HttpMethod> SAFE = Set.of(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.OPTIONS);

    private final boolean enabled;
    private final long skewSeconds;
    private final long nonceTtlSeconds;
    private final NonceStore nonceStore;
    private final FilterResponses filterResponses;

    public AntiReplayFilter(GatewayProps props, NonceStore nonceStore, FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        this.skewSeconds = props.security() == null ? 300 : props.security().replayTimestampSkewSeconds();
        this.nonceTtlSeconds = props.security() == null ? 600 : props.security().nonceTtlSeconds();
        this.nonceStore = nonceStore;
        this.filterResponses = filterResponses;
    }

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

    @Override
    public int getOrder() {
        return -120;
    }
}
