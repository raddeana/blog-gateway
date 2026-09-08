package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.config.GatewayProps;
import org.springframework.core.Ordered;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.util.MultiValueMap;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.util.List;
import java.util.Set;

/**
 * Anti-CSRF (request forgery) filter.
 *
 * <p>For state-changing methods (POST/PUT/PATCH/DELETE) on non-public endpoints:
 * <ul>
 *   <li>Validate the {@code Origin}/{@code Referer} against the allow-list.</li>
 *   <li>Enforce the double-submit pattern: {@code X-CSRF-Token} header must equal
 *       the {@code CSRF-TOKEN} cookie value.</li>
 * </ul>
 * <p>Login and refresh are exempt (first contact / no CSRF token yet).
 */
@Component
public class CsrfFilter implements WebFilter, Ordered {

    private static final Set<HttpMethod> SAFE = Set.of(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.OPTIONS);

    private final boolean enabled;
    private final Set<String> allowedOrigins;
    private final FilterResponses filterResponses;

    public CsrfFilter(GatewayProps props, FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        List<String> origins = props.security() == null ? List.of() : props.security().csrfAllowedOrigins();
        this.allowedOrigins = origins == null ? Set.of() : Set.copyOf(origins);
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
        String path = exchange.getRequest().getURI().getPath();
        // login / refresh are exempt: they precede CSRF token issuance / use refresh body
        if (path.endsWith("/auth/login") || path.endsWith("/auth/refresh")) {
            return chain.filter(exchange);
        }

        // 1. Origin / Referer check
        if (!originAllowed(exchange.getRequest())) {
            return filterResponses.reject(exchange, ResultCode.CSRF_INVALID, "origin not allowed");
        }

        // 2. Double-submit token
        String headerToken = exchange.getRequest().getHeaders().getFirst(SecurityHeaders.X_CSRF_TOKEN);
        HttpCookie cookie = exchange.getRequest().getCookies().getFirst(SecurityHeaders.CSRF_COOKIE);
        String cookieToken = cookie == null ? null : cookie.getValue();
        if (headerToken == null || headerToken.isBlank()
                || cookieToken == null || cookieToken.isBlank()
                || !constantTimeEquals(headerToken, cookieToken)) {
            return filterResponses.reject(exchange, ResultCode.CSRF_INVALID, "csrf token missing or mismatched");
        }
        return chain.filter(exchange);
    }

    private boolean originAllowed(ServerHttpRequest req) {
        String origin = req.getHeaders().getOrigin();
        if (origin == null || origin.isBlank()) {
            String referer = req.getHeaders().getFirst("Referer");
            if (referer == null || referer.isBlank()) {
                // non-browser client (no Origin/Referer) — allow, rely on token check below
                return true;
            }
            origin = originFromUri(referer);
        }
        return allowedOrigins.contains(origin);
    }

    private static String originFromUri(String uri) {
        try {
            URI u = URI.create(uri);
            String port = u.getPort() == -1 ? "" : ":" + u.getPort();
            return u.getScheme() + "://" + u.getHost() + port;
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null || a.length() != b.length()) {
            return false;
        }
        int r = 0;
        for (int i = 0; i < a.length(); i++) {
            r |= a.charAt(i) ^ b.charAt(i);
        }
        return r == 0;
    }

    @Override
    public int getOrder() {
        return -150;
    }
}
