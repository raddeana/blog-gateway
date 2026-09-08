package com.blog.gateway.domain.entity;

import java.util.List;

/** Authenticated principal (in-memory demo; replace with a user service / DB). */
public record AuthUser(
        String uid,
        String username,
        String encodedPassword,
        List<String> permissions
) {}
