package com.blog.gateway.domain.dto;

/**
 * Secondary-auth response: a short-lived token allowing sensitive operations.
 *
 * @param secondaryToken the step-up JWT to send in {@code X-Secondary-Token}
 * @param expiresIn      token TTL in seconds
 */
public record SecondaryAuthResponse(
        String secondaryToken,
        long expiresIn
) {}
