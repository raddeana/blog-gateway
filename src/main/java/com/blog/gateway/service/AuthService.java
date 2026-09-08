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

    private final UserStore userStore;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtil jwtUtil;
    private final SignatureUtil signatureUtil;
    private final TokenBlacklist tokenBlacklist;
    private final String signSecret;
    private final long accessTtl;
    private final long secondaryTtl;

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

    /** Revoke the access token's jti for its remaining lifetime. */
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

    /** Exchange a refresh token for a new access token. */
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

    /** Secondary password verification: returns a short-lived token. */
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

    public Mono<List<String>> permsForUid(String uid) {
        return userStore.findByUsername(uid)
                .map(AuthUser::permissions)
                .defaultIfEmpty(List.of());
    }
}
