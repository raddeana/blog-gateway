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

    private final boolean enabled;
    private final FilterResponses filterResponses;

    public IllegalCharFilter(GatewayProps props, FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        this.filterResponses = filterResponses;
    }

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

    @Override
    public int getOrder() {
        return -200;
    }
}
