package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.CharBlacklist;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.config.GatewayProps;
import org.springframework.core.Ordered;
import org.springframework.stereotype.Component;
import org.springframework.util.MultiValueMap;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Illegal-character validation for query parameters and the request path.
 * (Body string validation is performed by {@link CryptoFilter} after decryption.)
 */
@Component
public class IllegalCharFilter implements WebFilter, Ordered {

    /** Whether the security filter chain is enabled. */
    private final boolean enabled;

    private final FilterResponses filterResponses;

    /**
     * @param props           bound gateway properties (reads {@code security.enabled})
     * @param filterResponses helper for writing standardized rejection responses
     */
    public IllegalCharFilter(GatewayProps props, FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        this.filterResponses = filterResponses;
    }

    /**
     * Reject the request if the path or any query parameter contains a blacklisted
     * character (XSS / injection fragments). Body checks run later in
     * {@link CryptoFilter} after decryption.
     *
     * @param exchange the current server exchange
     * @param chain    the remaining filter chain
     * @return completion signal; rejects with {@link ResultCode#ILLEGAL_CHAR} on a hit
     */
    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (!enabled) {
            return chain.filter(exchange);
        }
        String path = exchange.getRequest().getURI().getPath();
        String pathReason = CharBlacklist.detect(path);
        if (pathReason != null) {
            return filterResponses.reject(exchange, ResultCode.ILLEGAL_CHAR, "path: " + pathReason);
        }
        MultiValueMap<String, String> params = exchange.getRequest().getQueryParams();
        for (var entry : params.entrySet()) {
            for (String v : entry.getValue()) {
                String reason = CharBlacklist.detect(v);
                if (reason != null) {
                    return filterResponses.reject(exchange, ResultCode.ILLEGAL_CHAR,
                            "param " + entry.getKey() + ": " + reason);
                }
            }
        }
        return chain.filter(exchange);
    }

    /** @return order {@code -200}: runs first in the security chain. */
    @Override
    public int getOrder() {
        return -200;
    }
}
