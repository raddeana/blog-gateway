package com.blog.gateway.domain.dto;

import java.util.List;

/**
 * Successful login response.
 *
 * @param accessToken  short-lived JWT access token
 * @param refreshToken long-lived refresh token
 * @param signKey      per-user HMAC key (base64) used to sign subsequent requests;
 *                     derived from the server secret so the token need not carry it
 * @param csrfToken    CSRF double-submit token to echo back via header + cookie
 * @param tokenType    always "Bearer"
 * @param expiresIn    access token TTL in seconds
 * @param permissions  permission codes attached to the token
 */
public record LoginResponse(
        String accessToken,
        String refreshToken,
        String signKey,
        String csrfToken,
        String tokenType,
        long expiresIn,
        List<String> permissions
) {}
