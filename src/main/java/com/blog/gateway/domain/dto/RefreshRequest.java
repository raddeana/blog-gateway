package com.blog.gateway.domain.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Refresh-token request body.
 *
 * @param refreshToken the long-lived refresh token (required)
 */
public record RefreshRequest(
        @NotBlank String refreshToken
) {}
