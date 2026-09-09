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

    /**
     * @param jwtUtil JWT parser used to validate secondary tokens
     */
    public SecondaryAuthService(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
    }

    /**
     * Verify a secondary token and extract its subject.
     *
     * @param token the {@code X-Secondary-Token} value
     * @return the token's subject (uid) when valid and of type {@code secondary};
     *         {@code null} when blank, malformed, expired, or the wrong token type
     */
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
