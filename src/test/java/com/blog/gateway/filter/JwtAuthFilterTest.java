package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.security.JwtUtil;
import com.blog.gateway.security.SignatureUtil;
import com.blog.gateway.security.TokenBlacklist;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link JwtAuthFilter}: token parsing, type check, revocation
 * check and attribute publishing.
 */
@ExtendWith(MockitoExtension.class)
class JwtAuthFilterTest {

    @Mock
    private WebFilterChain chain;
    @Mock
    private JwtUtil jwtUtil;
    @Mock
    private SignatureUtil signatureUtil;
    @Mock
    private TokenBlacklist tokenBlacklist;

    private JwtAuthFilter filter;

    @BeforeEach
    void setUp() {
        GatewayProps.Security sec = new GatewayProps.Security(
                "aes", "", "", "sign-secret", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        filter = new JwtAuthFilter(new GatewayProps(null, sec, List.of()),
                jwtUtil, signatureUtil, tokenBlacklist, new FilterResponses(new ObjectMapper()));
        lenient().when(chain.filter(any())).thenReturn(Mono.empty());
    }

    @Test
    void loginPath_passesWithoutToken() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/login").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void refreshPath_passesWithoutToken() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/refresh").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void missingBearer_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(401, ex.getResponse().getStatusCode().value());
    }

    @Test
    void expiredToken_rejected() {
        when(jwtUtil.parse("expired")).thenThrow(new ExpiredJwtException(null, null, "expired"));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list")
                        .header("Authorization", "Bearer expired").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void invalidToken_rejected() {
        when(jwtUtil.parse("bad")).thenThrow(new JwtException("bad"));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list")
                        .header("Authorization", "Bearer bad").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void nonAccessToken_rejected() {
        Claims claims = org.mockito.Mockito.mock(Claims.class);
        org.mockito.Mockito.when(claims.get("type")).thenReturn("refresh");
        when(jwtUtil.parse("rt")).thenReturn(claims);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list")
                        .header("Authorization", "Bearer rt").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void revokedToken_rejected() {
        Claims claims = org.mockito.Mockito.mock(Claims.class);
        org.mockito.Mockito.when(claims.get("type")).thenReturn("access");
        when(claims.getId()).thenReturn("jti-1");
        when(claims.getSubject()).thenReturn("admin");
        when(jwtUtil.parse("tok")).thenReturn(claims);
        when(tokenBlacklist.isRevoked("jti-1")).thenReturn(Mono.just(true));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list")
                        .header("Authorization", "Bearer tok").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void validToken_publishesAttributes() {
        Claims claims = org.mockito.Mockito.mock(Claims.class);
        org.mockito.Mockito.when(claims.get("type")).thenReturn("access");
        org.mockito.Mockito.when(claims.getOrDefault("username", "")).thenReturn("admin");
        when(claims.getId()).thenReturn("jti-1");
        when(claims.getSubject()).thenReturn("admin");
        when(jwtUtil.parse("tok")).thenReturn(claims);
        when(tokenBlacklist.isRevoked("jti-1")).thenReturn(Mono.just(false));
        when(signatureUtil.deriveKey("sign-secret", "admin")).thenReturn("derivedKey");

        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list")
                        .header("Authorization", "Bearer tok").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
        Assertions.assertEquals("admin", ex.getAttributes().get(SecurityHeaders.ATTR_USER_ID));
        Assertions.assertEquals("admin", ex.getAttributes().get(SecurityHeaders.ATTR_USERNAME));
        Assertions.assertEquals("derivedKey", ex.getAttributes().get(SecurityHeaders.ATTR_SIGN_KEY));
    }

    @Test
    void disabled_passesThrough() {
        GatewayProps.Security disabled = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), false);
        JwtAuthFilter f = new JwtAuthFilter(new GatewayProps(null, disabled, List.of()),
                jwtUtil, signatureUtil, tokenBlacklist, new FilterResponses(new ObjectMapper()));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        StepVerifier.create(f.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }
}
