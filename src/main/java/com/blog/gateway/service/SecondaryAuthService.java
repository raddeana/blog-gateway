package com.blog.gateway.service;

import com.blog.gateway.security.JwtUtil;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import org.springframework.stereotype.Service;

/**
 * Issues and verifies short-lived secondary-auth tokens used to gate
 * sensitive operations.
 */
@Service
public class SecondaryAuthService {

    private final JwtUtil jwtUtil;

    public SecondaryAuthService(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
    }

    /** Verify the secondary token; returns uid on success. */
    public String verify(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        try {
            Claims claims = jwtUtil.parse(token);
            if (!"secondary".equals(JwtUtil.type(claims))) {
                return null;
            }
            return claims.getSubject();
        } catch (JwtException e) {
            return null;
        }
    }
}
