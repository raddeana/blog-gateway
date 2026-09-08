package com.blog.gateway.domain.dto;

import jakarta.validation.constraints.NotBlank;

/** Secondary password verification request body (for sensitive operations). */
public record SecondaryAuthRequest(
        @NotBlank String password
) {}
