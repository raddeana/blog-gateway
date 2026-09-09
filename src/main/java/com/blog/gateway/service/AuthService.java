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
import io.jsonwebtoken.JwtException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.UUID;

/**
 * Authentication operations: login, logout, refresh, secondary password verify.
 *
 * <p>All methods are reactive ({@code Mono}-returning) to fit the WebFlux gateway.
 * User lookup is backed by MySQL via R2DBC ({@link UserStore}).
 */
@Service
public class AuthService {

    /** Reactive user lookup (MySQL via R2DBC). */
    private final UserStore userStore;

    /** Verifies {@code {noop}}/{@code {bcrypt}} prefixed stored passwords. */
    private final PasswordEncoder passwordEncoder;

    private final JwtUtil jwtUtil;
    private final SignatureUtil signatureUtil;
    private final TokenBlacklist tokenBlacklist;

    /** Master secret for deriving per-user signing keys. */
    private final String signSecret;

    /** Access token lifetime in seconds. */
    private final long accessTtl;

    /** Secondary token lifetime in seconds. */
    private final long secondaryTtl;

    /**
     * @param userStore       reactive user lookup
     * @param passwordEncoder password matcher
     * @param jwtUtil         JWT issuer/parser
     * @param signatureUtil   per-user signKey derivation
     * @param tokenBlacklist  logout blacklist
     * @param props           bound gateway properties (reads sign secret and TTLs)
     */
    public AuthService(UserStore userStore,
                       PasswordEncoder passwordEncoder,
                       JwtUtil jwtUtil,
                       SignatureUtil signatureUtil,
                       TokenBlacklist tokenBlacklist,
                       GatewayProps props) {
        this.userStore = userStore;
        this.passwordEncoder = passwordEncoder;
        this.jwtUtil = jwtUtil;
        this.signatureUtil = signatureUtil;
        this.tokenBlacklist = tokenBlacklist;
        this.signSecret = props.security().signSecret();
        this.accessTtl = props.jwt().accessTokenTtl();
        this.secondaryTtl = props.jwt().secondaryTokenTtl();
    }

    /**
     * Authenticate a user and mint access/refresh tokens plus a per-user signKey.
     *
     * @param req login credentials
     * @return the login response with tokens, signKey and CSRF token
     * @throws BizException {@link ResultCode#UNAUTHORIZED} on unknown user or bad password
     */
    public Mono<LoginResponse> login(LoginRequest req) {
        return userStore.findByUsername(req.username())
                .switchIfEmpty(Mono.error(new BizException(ResultCode.UNAUTHORIZED, "invalid username or password")))
                .flatMap(user -> {
                    if (!passwordEncoder.matches(req.password(), user.encodedPassword())) {
                        return Mono.error(new BizException(ResultCode.UNAUTHORIZED, "invalid username or password"));
                    }
                    String signKey = signatureUtil.deriveKey(signSecret, user.uid());
                    String csrf = UUID.randomUUID().toString().replace("-", "");
                    String access = jwtUtil.issueAccess(user.uid(), user.username(), user.permissions());
                    String refresh = jwtUtil.issueRefresh(user.uid());
                    return Mono.just(new LoginResponse(
                            access, refresh, signKey, csrf, "Bearer", accessTtl, user.permissions()
                    ));
                });
    }

    /**
     * Revoke an access token by blacklisting its jti until it naturally expires.
     *
     * @param accessToken the raw access token (may be {@code null} or already invalid)
     * @return completion signal; no-op when the token is absent or unparseable
     */
    public Mono<Void> logout(String accessToken) {
        if (accessToken == null || accessToken.isBlank()) {
            return Mono.empty();
        }
        Claims claims;
        try {
            claims = jwtUtil.parse(accessToken);
        } catch (JwtException e) {
            // already invalid/expired — nothing to revoke
            return Mono.empty();
        }
        String jti = claims.getId();
        long remaining = (claims.getExpiration().getTime() - System.currentTimeMillis()) / 1000L;
        return tokenBlacklist.revoke(jti, remaining);
    }

    /**
     * Exchange a valid refresh token for a new access token.
     *
     * @param req refresh request carrying the refresh token
     * @return a login response with the new access token and the original refresh token
     * @throws BizException {@link ResultCode#TOKEN_INVALID} if the token is invalid/not a
     *                      refresh token, or {@link ResultCode#UNAUTHORIZED} if the user is gone
     */
    public Mono<LoginResponse> refresh(RefreshRequest req) {
        Claims claims;
        try {
            claims = jwtUtil.parse(req.refreshToken());
        } catch (JwtException e) {
            return Mono.error(new BizException(ResultCode.TOKEN_INVALID, "refresh token invalid or expired"));
        }
        if (!"refresh".equals(JwtUtil.type(claims))) {
            return Mono.error(new BizException(ResultCode.TOKEN_INVALID, "not a refresh token"));
        }
        String uid = claims.getSubject();
        return userStore.findByUsername(uid)
                .switchIfEmpty(Mono.error(new BizException(ResultCode.UNAUTHORIZED, "user not found")))
                .map(user -> {
                    String access = jwtUtil.issueAccess(user.uid(), user.username(), user.permissions());
                    return new LoginResponse(
                            access, req.refreshToken(),
                            signatureUtil.deriveKey(signSecret, uid),
                            UUID.randomUUID().toString().replace("-", ""),
                            "Bearer", accessTtl, user.permissions()
                    );
                });
    }

    /**
     * Verify the user's password for step-up access and issue a short-lived token.
     *
     * @param uid         the authenticated user id (JWT subject)
     * @param rawPassword the password submitted for the second verification
     * @return a response with the secondary token and its TTL
     * @throws BizException {@link ResultCode#UNAUTHORIZED} if the user is gone or password mismatches
     */
    public Mono<SecondaryAuthResponse> secondary(String uid, String rawPassword) {
        return userStore.findByUsername(uid)
                .switchIfEmpty(Mono.error(new BizException(ResultCode.UNAUTHORIZED, "secondary password incorrect")))
                .flatMap(user -> {
                    if (!passwordEncoder.matches(rawPassword, user.encodedPassword())) {
                        return Mono.error(new BizException(ResultCode.UNAUTHORIZED, "secondary password incorrect"));
                    }
                    String token = jwtUtil.issueSecondary(uid);
                    return Mono.just(new SecondaryAuthResponse(token, secondaryTtl));
                });
    }

    /**
     * Look up the permission codes for a user id.
     *
     * @param uid the user id (username)
     * @return the permission list; empty when the user is not found
     */
    public Mono<List<String>> permsForUid(String uid) {
        return userStore.findByUsername(uid)
                .map(AuthUser::permissions)
                .defaultIfEmpty(List.of());
    }
}
