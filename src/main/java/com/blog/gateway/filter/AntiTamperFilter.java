package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.security.SignatureUtil;
import org.springframework.core.Ordered;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.util.Set;

/**
 * Anti-tamper filter. For authenticated, non-safe requests, verifies the
 * {@code X-Signature} HMAC-SHA256 over {@code method\npath\ntimestamp\nnonce\nsha256(body)}.
 *
 * <p>Depends on {@link CryptoFilter} having produced {@link SecurityHeaders#ATTR_PLAIN_BODY}
 * and {@link JwtAuthFilter} having set {@link SecurityHeaders#ATTR_SIGN_KEY}.
 */
@Component
public class AntiTamperFilter implements WebFilter, Ordered {

    private static final Set<HttpMethod> SAFE = Set.of(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.OPTIONS);

    private final boolean enabled;
    private final SignatureUtil signatureUtil;
    private final FilterResponses filterResponses;

    public AntiTamperFilter(GatewayProps props, SignatureUtil signatureUtil, FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        this.signatureUtil = signatureUtil;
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
        Object uidObj = exchange.getAttributes().get(SecurityHeaders.ATTR_USER_ID);
        if (uidObj == null) {
            // unauthenticated request (e.g. login) — no per-user signKey available
            return chain.filter(exchange);
        }
        Object signKeyObj = exchange.getAttributes().get(SecurityHeaders.ATTR_SIGN_KEY);
        if (!(signKeyObj instanceof String signKey) || signKey.isBlank()) {
            return filterResponses.reject(exchange, ResultCode.SIGNATURE_INVALID, "signing key unavailable");
        }
        String signature = exchange.getRequest().getHeaders().getFirst(SecurityHeaders.X_SIGNATURE);
        String timestamp = exchange.getRequest().getHeaders().getFirst(SecurityHeaders.X_TIMESTAMP);
        String nonce = exchange.getRequest().getHeaders().getFirst(SecurityHeaders.X_NONCE);
        if (signature == null || signature.isBlank() || timestamp == null || nonce == null) {
            return filterResponses.reject(exchange, ResultCode.SIGNATURE_INVALID,
                    "missing X-Signature / X-Timestamp / X-Nonce");
        }
        byte[] plain = bodyBytes(exchange);
        String bodyHash = signatureUtil.sha256Hex(plain);
        String path = exchange.getRequest().getURI().getPath();
        if (!signatureUtil.verify(signature, signKey, method.name(), path, timestamp, nonce, bodyHash)) {
            return filterResponses.reject(exchange, ResultCode.SIGNATURE_INVALID, "signature mismatch");
        }
        return chain.filter(exchange);
    }

    private static byte[] bodyBytes(ServerWebExchange exchange) {
        Object o = exchange.getAttributes().get(SecurityHeaders.ATTR_PLAIN_BODY);
        return o instanceof byte[] b ? b : new byte[0];
    }

    @Override
    public int getOrder() {
        return -60;
    }
}
