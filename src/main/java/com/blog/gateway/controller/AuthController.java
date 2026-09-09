package com.blog.gateway.controller;

import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.common.result.Result;
import com.blog.gateway.domain.dto.LoginRequest;
import com.blog.gateway.domain.dto.LoginResponse;
import com.blog.gateway.domain.dto.RefreshRequest;
import com.blog.gateway.domain.dto.SecondaryAuthRequest;
import com.blog.gateway.domain.dto.SecondaryAuthResponse;
import com.blog.gateway.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpCookie;
import org.springframework.http.ResponseCookie;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.Map;

/**
 * Authentication endpoints (served by the gateway itself, NOT proxied).
 *
 * <ul>
 *   <li>POST /auth/login — username/password → tokens</li>
 *   <li>POST /auth/logout — revoke current access token</li>
 *   <li>POST /auth/refresh — refresh token → new access token</li>
 *   <li>POST /auth/secondary — secondary password → short-lived step-up token</li>
 *   <li>GET  /auth/check — validate current token</li>
 * </ul>
 */
@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthService authService;

    /**
     * @param authService authentication business logic
     */
    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    /**
     * Authenticate with username/password and issue tokens. Also sets the CSRF
     * double-submit cookie.
     *
     * @param req      login credentials (validated)
     * @param exchange current exchange (used to add the Set-Cookie)
     * @return a successful result wrapping the tokens and signKey
     */
    @PostMapping("/login")
    public Mono<Result<LoginResponse>> login(@Valid @RequestBody LoginRequest req,
                                             ServerWebExchange exchange) {
        return authService.login(req)
                .doOnNext(resp -> {
                    // issue CSRF double-submit cookie (JS-readable, SameSite=Lax)
                    ResponseCookie cookie = ResponseCookie.from(SecurityHeaders.CSRF_COOKIE, resp.csrfToken())
                            .path("/")
                            .sameSite("Lax")
                            .httpOnly(false)
                            .secure(false)
                            .maxAge(7 * 24 * 3600)
                            .build();
                    exchange.getResponse().addCookie(cookie);
                })
                .map(Result::ok);
    }

    /**
     * Revoke the current access token (add its jti to the Redis blacklist).
     *
     * @param authHeader the {@code Authorization} header (Bearer token), optional
     * @return an empty successful result
     */
    @PostMapping("/logout")
    public Mono<Result<Void>> logout(@RequestHeader(value = SecurityHeaders.AUTHORIZATION, required = false)
                                     String authHeader) {
        String token = stripBearer(authHeader);
        return authService.logout(token).thenReturn(Result.ok());
    }

    /**
     * Exchange a valid refresh token for a new access token.
     *
     * @param req refresh request containing the refresh token
     * @return a successful result wrapping the new tokens
     */
    @PostMapping("/refresh")
    public Mono<Result<LoginResponse>> refresh(@Valid @RequestBody RefreshRequest req) {
        return authService.refresh(req).map(Result::ok);
    }

    /**
     * Verify the user's password a second time and issue a short-lived step-up token.
     *
     * @param req      secondary request containing the password
     * @param exchange current exchange (to read the authenticated uid)
     * @return a successful result wrapping the secondary token
     */
    @PostMapping("/secondary")
    public Mono<Result<SecondaryAuthResponse>> secondary(@Valid @RequestBody SecondaryAuthRequest req,
                                                         ServerWebExchange exchange) {
        String uid = attribute(exchange, SecurityHeaders.ATTR_USER_ID);
        return authService.secondary(uid, req.password()).map(Result::ok);
    }

    /**
     * Validate the current access token and echo the authenticated identity.
     *
     * @param exchange current exchange
     * @return uid, username and a {@code valid} flag (filters already rejected invalid tokens)
     */
    @GetMapping("/check")
    public Mono<Result<Map<String, Object>>> check(ServerWebExchange exchange) {
        String uid = attribute(exchange, SecurityHeaders.ATTR_USER_ID);
        String username = attribute(exchange, SecurityHeaders.ATTR_USERNAME);
        return Mono.just(Result.ok(Map.of(
                "uid", uid == null ? "" : uid,
                "username", username == null ? "" : username,
                "valid", uid != null
        )));
    }

    /**
     * Extract the raw token from an Authorization header value.
     *
     * @param header the full header value (may be {@code null})
     * @return the token without the {@code Bearer } prefix, or {@code null}
     */
    private static String stripBearer(String header) {
        if (header == null) {
            return null;
        }
        return header.startsWith(SecurityHeaders.BEARER_PREFIX)
                ? header.substring(SecurityHeaders.BEARER_PREFIX.length()).trim()
                : header.trim();
    }

    /**
     * Read a String exchange attribute published by the security filters.
     *
     * @param exchange current exchange
     * @param key      attribute key (see {@link SecurityHeaders})
     * @return the attribute as a string, or {@code null} if absent
     */
    private static String attribute(ServerWebExchange exchange, String key) {
        Object v = exchange.getAttributes().get(key);
        return v == null ? null : v.toString();
    }
}
