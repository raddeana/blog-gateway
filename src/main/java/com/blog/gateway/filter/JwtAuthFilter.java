package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.security.JwtUtil;
import com.blog.gateway.security.SignatureUtil;
import com.blog.gateway.security.TokenBlacklist;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import org.springframework.core.Ordered;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.util.List;

/**
 * JWT authentication filter. Validates the Bearer access token, rejects revoked
 * (logged-out) tokens, and publishes uid / username / permissions / signKey as
 * exchange attributes for downstream filters.
 *
 * <p>{@code /auth/login} and {@code /auth/refresh} are public (no access token).
 */
@Component
public class JwtAuthFilter implements WebFilter, Ordered {

    /** Whether the security filter chain is enabled. */
    private final boolean enabled;

    /** Master secret used to derive the per-user signing key exposed downstream. */
    private final String signSecret;

    private final JwtUtil jwtUtil;
    private final SignatureUtil signatureUtil;
    private final TokenBlacklist tokenBlacklist;
    private final FilterResponses filterResponses;

    /**
     * @param props           bound gateway properties
     * @param jwtUtil         JWT parser/issuer
     * @param signatureUtil   used to derive the per-user signKey attribute
     * @param tokenBlacklist  Redis logout blacklist
     * @param filterResponses helper for writing standardized rejection responses
     */
    public JwtAuthFilter(GatewayProps props, JwtUtil jwtUtil,
                         SignatureUtil signatureUtil, TokenBlacklist tokenBlacklist,
                         FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        this.signSecret = props.security() == null ? "" : props.security().signSecret();
        this.jwtUtil = jwtUtil;
        this.signatureUtil = signatureUtil;
        this.tokenBlacklist = tokenBlacklist;
        this.filterResponses = filterResponses;
    }

    /**
     * Authenticate the Bearer access token: parse/verify it, ensure it is an access
     * type and not revoked, then publish identity attributes to the exchange.
     *
     * @param exchange the current server exchange
     * @param chain    the remaining filter chain
     * @return completion signal; rejects 401/expired/invalid/revoked as appropriate
     */
    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (!enabled) {
            return chain.filter(exchange);
        }
        String path = exchange.getRequest().getURI().getPath();
        if (path.endsWith("/auth/login") || path.endsWith("/auth/refresh")) {
            return chain.filter(exchange);
        }
        String auth = exchange.getRequest().getHeaders().getFirst(SecurityHeaders.AUTHORIZATION);
        if (auth == null || !auth.startsWith(SecurityHeaders.BEARER_PREFIX)) {
            return filterResponses.reject(exchange, ResultCode.UNAUTHORIZED, "missing bearer token");
        }
        String token = auth.substring(SecurityHeaders.BEARER_PREFIX.length()).trim();
        Claims claims;
        try {
            claims = jwtUtil.parse(token);
        } catch (ExpiredJwtException e) {
            return filterResponses.reject(exchange, ResultCode.TOKEN_EXPIRED);
        } catch (JwtException e) {
            return filterResponses.reject(exchange, ResultCode.TOKEN_INVALID);
        }
        if (!"access".equals(JwtUtil.type(claims))) {
            return filterResponses.reject(exchange, ResultCode.TOKEN_INVALID, "not an access token");
        }
        String jti = claims.getId();
        String uid = claims.getSubject();
        return tokenBlacklist.isRevoked(jti)
                .flatMap(revoked -> {
                    if (revoked) {
                        return filterResponses.reject(exchange, ResultCode.TOKEN_REVOKED);
                    }
                    List<String> perms = JwtUtil.perms(claims);
                    exchange.getAttributes().put(SecurityHeaders.ATTR_USER_ID, uid);
                    exchange.getAttributes().put(SecurityHeaders.ATTR_USERNAME,
                            claims.getOrDefault("username", "").toString());
                    exchange.getAttributes().put(SecurityHeaders.ATTR_PERMS, perms);
                    exchange.getAttributes().put(SecurityHeaders.ATTR_SIGN_KEY,
                            signatureUtil.deriveKey(signSecret, uid));
                    return chain.filter(exchange);
                });
    }

    /** @return order {@code -100}: after anti-replay, before crypto. */
    @Override
    public int getOrder() {
        return -100;
    }
}
