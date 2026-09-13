package com.blog.gateway.service;

import com.blog.gateway.common.exception.BizException;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.domain.UserStore;
import com.blog.gateway.domain.dto.LoginRequest;
import com.blog.gateway.domain.dto.LoginResponse;
import com.blog.gateway.domain.dto.RefreshRequest;
import com.blog.gateway.domain.dto.SecondaryAuthResponse;
import com.blog.gateway.domain.entity.AuthUser;
import com.blog.gateway.security.JwtUtil;
import com.blog.gateway.security.SignatureUtil;
import com.blog.gateway.security.TokenBlacklist;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.Date;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link AuthService}: login, logout, refresh, secondary auth
 * and permission lookup. All collaborators are mocked.
 */
@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserStore userStore;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private JwtUtil jwtUtil;
    @Mock
    private SignatureUtil signatureUtil;
    @Mock
    private TokenBlacklist tokenBlacklist;
    @Mock
    private GatewayProps props;

    private AuthService authService;

    private static final AuthUser ADMIN = new AuthUser(
            "admin", "admin", "{noop}admin123", List.of("blog:read", "blog:manage"));

    @BeforeEach
    void setUp() {
        GatewayProps.Jwt jwt = new GatewayProps.Jwt("secret", 900, 604800, 300);
        GatewayProps.Security security = new GatewayProps.Security(
                "aes", "", "", "sign-secret", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        when(props.jwt()).thenReturn(jwt);
        when(props.security()).thenReturn(security);

        authService = new AuthService(userStore, passwordEncoder, jwtUtil,
                signatureUtil, tokenBlacklist, props);
    }

    // ------------------------------------------------------------------ login

    @Test
    void login_shouldFailWhenUserNotFound() {
        when(userStore.findByUsername("ghost")).thenReturn(Mono.empty());

        StepVerifier.create(authService.login(new LoginRequest("ghost", "pwd")))
                .expectErrorSatisfies(e -> {
                    Assertions.assertInstanceOf(BizException.class, e);
                    Assertions.assertEquals(ResultCode.UNAUTHORIZED, ((BizException) e).resultCode());
                })
                .verify();
    }

    @Test
    void login_shouldFailWhenPasswordMismatch() {
        when(userStore.findByUsername("admin")).thenReturn(Mono.just(ADMIN));
        when(passwordEncoder.matches("wrong", "{noop}admin123")).thenReturn(false);

        StepVerifier.create(authService.login(new LoginRequest("admin", "wrong")))
                .expectErrorSatisfies(e ->
                        Assertions.assertEquals(ResultCode.UNAUTHORIZED, ((BizException) e).resultCode()))
                .verify();
    }

    @Test
    void login_shouldReturnTokensOnSuccess() {
        when(userStore.findByUsername("admin")).thenReturn(Mono.just(ADMIN));
        when(passwordEncoder.matches("admin123", "{noop}admin123")).thenReturn(true);
        when(signatureUtil.deriveKey("sign-secret", "admin")).thenReturn("signKeyB64");
        when(jwtUtil.issueAccess("admin", "admin", ADMIN.permissions())).thenReturn("access-token");
        when(jwtUtil.issueRefresh("admin")).thenReturn("refresh-token");

        StepVerifier.create(authService.login(new LoginRequest("admin", "admin123")))
                .assertNext(resp -> {
                    Assertions.assertEquals("access-token", resp.accessToken());
                    Assertions.assertEquals("refresh-token", resp.refreshToken());
                    Assertions.assertEquals("signKeyB64", resp.signKey());
                    Assertions.assertFalse(resp.csrfToken().isBlank());
                    Assertions.assertEquals("Bearer", resp.tokenType());
                    Assertions.assertEquals(900, resp.expiresIn());
                    Assertions.assertEquals(ADMIN.permissions(), resp.permissions());
                })
                .verifyComplete();
    }

    // ----------------------------------------------------------------- logout

    @Test
    void logout_shouldBeNoopWhenTokenBlank() {
        StepVerifier.create(authService.logout(null))
                .verifyComplete();
        StepVerifier.create(authService.logout(""))
                .verifyComplete();
        verify(tokenBlacklist, never()).revoke(any(), anyLong());
    }

    @Test
    void logout_shouldBeNoopWhenTokenUnparseable() {
        when(jwtUtil.parse("garbage")).thenThrow(new io.jsonwebtoken.JwtException("bad"));

        StepVerifier.create(authService.logout("garbage"))
                .verifyComplete();
        verify(tokenBlacklist, never()).revoke(any(), anyLong());
    }

    @Test
    void logout_shouldBlacklistJtiWithRemainingTtl() {
        Claims claims = org.mockito.Mockito.mock(Claims.class);
        when(claims.getId()).thenReturn("jti-1");
        long future = System.currentTimeMillis() + 300_000L;
        when(claims.getExpiration()).thenReturn(new Date(future));
        when(jwtUtil.parse("valid-access")).thenReturn(claims);
        when(tokenBlacklist.revoke(eq("jti-1"), anyLong())).thenReturn(Mono.empty());

        StepVerifier.create(authService.logout("valid-access"))
                .verifyComplete();

        verify(tokenBlacklist).revoke(eq("jti-1"), anyLong());
    }

    // ---------------------------------------------------------------- refresh

    @Test
    void refresh_shouldFailWhenTokenInvalid() {
        when(jwtUtil.parse("bad")).thenThrow(new io.jsonwebtoken.JwtException("bad"));

        StepVerifier.create(authService.refresh(new RefreshRequest("bad")))
                .expectErrorSatisfies(e ->
                        Assertions.assertEquals(ResultCode.TOKEN_INVALID, ((BizException) e).resultCode()))
                .verify();
    }

    @Test
    void refresh_shouldFailWhenNotRefreshToken() {
        Claims claims = org.mockito.Mockito.mock(Claims.class);
        when(jwtUtil.parse("access-token")).thenReturn(claims);
        // JwtUtil.type reads claims.get("type"); simulate it returning "access"
        org.mockito.Mockito.when(claims.get("type")).thenReturn("access");

        StepVerifier.create(authService.refresh(new RefreshRequest("access-token")))
                .expectErrorSatisfies(e ->
                        Assertions.assertEquals(ResultCode.TOKEN_INVALID, ((BizException) e).resultCode()))
                .verify();
    }

    @Test
    void refresh_shouldFailWhenUserGone() {
        Claims claims = org.mockito.Mockito.mock(Claims.class);
        when(jwtUtil.parse("refresh-token")).thenReturn(claims);
        when(claims.getSubject()).thenReturn("admin");
        org.mockito.Mockito.when(claims.get("type")).thenReturn("refresh");
        when(userStore.findByUsername("admin")).thenReturn(Mono.empty());

        StepVerifier.create(authService.refresh(new RefreshRequest("refresh-token")))
                .expectErrorSatisfies(e ->
                        Assertions.assertEquals(ResultCode.UNAUTHORIZED, ((BizException) e).resultCode()))
                .verify();
    }

    @Test
    void refresh_shouldIssueNewAccessToken() {
        Claims claims = org.mockito.Mockito.mock(Claims.class);
        when(jwtUtil.parse("refresh-token")).thenReturn(claims);
        when(claims.getSubject()).thenReturn("admin");
        org.mockito.Mockito.when(claims.get("type")).thenReturn("refresh");
        when(userStore.findByUsername("admin")).thenReturn(Mono.just(ADMIN));
        when(jwtUtil.issueAccess("admin", "admin", ADMIN.permissions())).thenReturn("new-access");
        when(signatureUtil.deriveKey("sign-secret", "admin")).thenReturn("sk");

        StepVerifier.create(authService.refresh(new RefreshRequest("refresh-token")))
                .assertNext(resp -> {
                    Assertions.assertEquals("new-access", resp.accessToken());
                    Assertions.assertEquals("refresh-token", resp.refreshToken());
                })
                .verifyComplete();
    }

    // --------------------------------------------------------------- secondary

    @Test
    void secondary_shouldFailWhenUserNotFound() {
        when(userStore.findByUsername("ghost")).thenReturn(Mono.empty());

        StepVerifier.create(authService.secondary("ghost", "pwd"))
                .expectErrorSatisfies(e ->
                        Assertions.assertEquals(ResultCode.UNAUTHORIZED, ((BizException) e).resultCode()))
                .verify();
    }

    @Test
    void secondary_shouldFailWhenPasswordMismatch() {
        when(userStore.findByUsername("admin")).thenReturn(Mono.just(ADMIN));
        when(passwordEncoder.matches("wrong", "{noop}admin123")).thenReturn(false);

        StepVerifier.create(authService.secondary("admin", "wrong"))
                .expectErrorSatisfies(e ->
                        Assertions.assertEquals(ResultCode.UNAUTHORIZED, ((BizException) e).resultCode()))
                .verify();
    }

    @Test
    void secondary_shouldIssueTokenOnSuccess() {
        when(userStore.findByUsername("admin")).thenReturn(Mono.just(ADMIN));
        when(passwordEncoder.matches("admin123", "{noop}admin123")).thenReturn(true);
        when(jwtUtil.issueSecondary("admin")).thenReturn("secondary-token");

        StepVerifier.create(authService.secondary("admin", "admin123"))
                .assertNext(resp -> {
                    Assertions.assertEquals("secondary-token", resp.secondaryToken());
                    Assertions.assertEquals(300, resp.expiresIn());
                })
                .verifyComplete();
    }

    // ------------------------------------------------------------- permsForUid

    @Test
    void permsForUid_shouldReturnPermsWhenUserFound() {
        when(userStore.findByUsername("admin")).thenReturn(Mono.just(ADMIN));

        StepVerifier.create(authService.permsForUid("admin"))
                .assertNext(perms -> Assertions.assertEquals(ADMIN.permissions(), perms))
                .verifyComplete();
    }

    @Test
    void permsForUid_shouldReturnEmptyWhenUserNotFound() {
        when(userStore.findByUsername("ghost")).thenReturn(Mono.empty());

        StepVerifier.create(authService.permsForUid("ghost"))
                .assertNext(perms -> Assertions.assertEquals(List.of(), perms))
                .verifyComplete();
    }
}
