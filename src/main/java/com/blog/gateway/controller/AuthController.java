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

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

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

    @PostMapping("/logout")
    public Mono<Result<Void>> logout(@RequestHeader(value = SecurityHeaders.AUTHORIZATION, required = false)
                                     String authHeader) {
        String token = stripBearer(authHeader);
        return authService.logout(token).thenReturn(Result.ok());
    }

    @PostMapping("/refresh")
    public Mono<Result<LoginResponse>> refresh(@Valid @RequestBody RefreshRequest req) {
        return authService.refresh(req).map(Result::ok);
    }

    @PostMapping("/secondary")
    public Mono<Result<SecondaryAuthResponse>> secondary(@Valid @RequestBody SecondaryAuthRequest req,
                                                         ServerWebExchange exchange) {
        String uid = attribute(exchange, SecurityHeaders.ATTR_USER_ID);
        return authService.secondary(uid, req.password()).map(Result::ok);
    }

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

    private static String stripBearer(String header) {
        if (header == null) {
            return null;
        }
        return header.startsWith(SecurityHeaders.BEARER_PREFIX)
                ? header.substring(SecurityHeaders.BEARER_PREFIX.length()).trim()
                : header.trim();
    }

    private static String attribute(ServerWebExchange exchange, String key) {
        Object v = exchange.getAttributes().get(key);
        return v == null ? null : v.toString();
    }
}
