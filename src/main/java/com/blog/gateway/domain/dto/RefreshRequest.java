package com.blog.gateway.domain.dto;

import jakarta.validation.constraints.NotBlank;

/** Refresh-token request body. */
public record RefreshRequest(
        @NotBlank String refreshToken
) {}
