package com.blog.gateway.domain.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Secondary (step-up) password verification request body for sensitive operations.
 *
 * @param password the user's password, submitted a second time (required)
 */
public record SecondaryAuthRequest(
        @NotBlank String password
) {}
