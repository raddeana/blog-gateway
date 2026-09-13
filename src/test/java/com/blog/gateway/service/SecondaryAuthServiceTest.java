package com.blog.gateway.service;

import com.blog.gateway.security.JwtUtil;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link SecondaryAuthService}: secondary token verification.
 */
@ExtendWith(MockitoExtension.class)
class SecondaryAuthServiceTest {

    @Mock
    private JwtUtil jwtUtil;

    private SecondaryAuthService secondaryAuthService;

    @BeforeEach
    void setUp() {
        secondaryAuthService = new SecondaryAuthService(jwtUtil);
    }

    @Test
    void verify_shouldReturnNullWhenTokenBlank() {
        Assertions.assertNull(secondaryAuthService.verify(null));
        Assertions.assertNull(secondaryAuthService.verify(""));
        Assertions.assertNull(secondaryAuthService.verify("   "));
    }

    @Test
    void verify_shouldReturnSubjectForValidSecondaryToken() {
        Claims claims = org.mockito.Mockito.mock(Claims.class);
        when(jwtUtil.parse("secondary-token")).thenReturn(claims);
        when(claims.get("type")).thenReturn("secondary");
        when(claims.getSubject()).thenReturn("admin");

        Assertions.assertEquals("admin", secondaryAuthService.verify("secondary-token"));
    }

    @Test
    void verify_shouldRejectAccessToken() {
        Claims claims = org.mockito.Mockito.mock(Claims.class);
        when(jwtUtil.parse("access-token")).thenReturn(claims);
        when(claims.get("type")).thenReturn("access");

        Assertions.assertNull(secondaryAuthService.verify("access-token"));
    }

    @Test
    void verify_shouldRejectRefreshToken() {
        Claims claims = org.mockito.Mockito.mock(Claims.class);
        when(jwtUtil.parse("refresh-token")).thenReturn(claims);
        when(claims.get("type")).thenReturn("refresh");

        Assertions.assertNull(secondaryAuthService.verify("refresh-token"));
    }

    @Test
    void verify_shouldReturnNullOnJwtException() {
        when(jwtUtil.parse("expired")).thenThrow(new JwtException("expired"));
        Assertions.assertNull(secondaryAuthService.verify("expired"));
    }
}
