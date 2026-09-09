package com.blog.gateway.domain.entity;

import java.util.List;

/**
 * Authenticated principal mapped from the {@code gateway_user} row.
 *
 * @param uid             stable user identifier (the username; also the JWT subject)
 * @param username        login name
 * @param encodedPassword stored password with encoder prefix ({@code {noop}}/{@code {bcrypt}})
 * @param permissions     permission codes granted to the user
 */
public record AuthUser(
        String uid,
        String username,
        String encodedPassword,
        List<String> permissions
) {}
