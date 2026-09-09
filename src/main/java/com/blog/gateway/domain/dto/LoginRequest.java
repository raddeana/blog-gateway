package com.blog.gateway.domain.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Login request body.
 *
 * @param username login name (required)
 * @param password raw password (required)
 */
public record LoginRequest(
        @NotBlank String username,
        @NotBlank String password
) {}
