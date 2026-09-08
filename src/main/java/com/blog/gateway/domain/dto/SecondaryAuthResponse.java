package com.blog.gateway.domain.dto;

/** Secondary-auth response: a short-lived token allowing sensitive operations. */
public record SecondaryAuthResponse(
        String secondaryToken,
        long expiresIn
) {}
