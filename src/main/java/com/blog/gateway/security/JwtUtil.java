package com.blog.gateway.security;

import com.blog.gateway.config.GatewayProps;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/**
 * JWT issuer / parser using jjwt 0.12.x.
 *
 * <p>Token kinds:
 * <ul>
 *   <li><b>access</b>  — short-lived, claims: uid, username, perms, jti, type=access</li>
 *   <li><b>refresh</b> — long-lived, claims: uid, type=refresh (only used to mint access)</li>
 *   <li><b>secondary</b> — 5 min, claims: uid, type=secondary</li>
 * </ul>
 */
@Component
public class JwtUtil {

    private final SecretKey key;
    private final long accessTtl;
    private final long refreshTtl;
    private final long secondaryTtl;

    public JwtUtil(GatewayProps props) {
        GatewayProps.Jwt jwt = props.jwt();
        this.key = Keys.hmacShaKeyFor(jwt.secret().getBytes(StandardCharsets.UTF_8));
        this.accessTtl = jwt.accessTokenTtl();
        this.refreshTtl = jwt.refreshTokenTtl();
        this.secondaryTtl = jwt.secondaryTokenTtl();
    }

    public String issueAccess(String uid, String username, List<String> perms) {
        long now = System.currentTimeMillis();
        return Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(uid)
                .claim("username", username)
                .claim("perms", perms)
                .claim("type", "access")
                .issuedAt(new Date(now))
                .expiration(new Date(now + accessTtl * 1000L))
                .signWith(key)
                .compact();
    }

    public String issueRefresh(String uid) {
        long now = System.currentTimeMillis();
        return Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(uid)
                .claim("type", "refresh")
                .issuedAt(new Date(now))
                .expiration(new Date(now + refreshTtl * 1000L))
                .signWith(key)
                .compact();
    }

    public String issueSecondary(String uid) {
        long now = System.currentTimeMillis();
        return Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(uid)
                .claim("type", "secondary")
                .issuedAt(new Date(now))
                .expiration(new Date(now + secondaryTtl * 1000L))
                .signWith(key)
                .compact();
    }

    /** Parse and verify; throws {@link JwtException} on invalid/expired. */
    public Claims parse(String token) {
        return Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    @SuppressWarnings("unchecked")
    public static List<String> perms(Claims claims) {
        Object v = claims.get("perms");
        return v instanceof List ? (List<String>) v : List.of();
    }

    public static String type(Claims claims) {
        Object v = claims.get("type");
        return v == null ? "access" : v.toString();
    }
}
