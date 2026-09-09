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
 * JWT issuer and parser backed by jjwt 0.12.x.
 *
 * <p>Three token kinds are minted, distinguished by the {@code type} claim:
 * <ul>
 *   <li><b>access</b> &mdash; short-lived; carries {@code uid}, {@code username},
 *       {@code perms}, {@code jti} and {@code type=access}. Used for normal API
 *       authentication and checked against the Redis logout blacklist.</li>
 *   <li><b>refresh</b> &mdash; long-lived; carries only {@code uid} and
 *       {@code type=refresh}. Accepted solely by {@code /auth/refresh} to mint a
 *       new access token.</li>
 *   <li><b>secondary</b> &mdash; 5-minute; carries {@code uid} and
 *       {@code type=secondary}. Required on sensitive routes after a second
 *       password verification.</li>
 * </ul>
 *
 * <p>All tokens are signed with HS256 using the configured secret
 * ({@code gateway.jwt.secret}, UTF-8 bytes; must be &ge; 32 bytes).
 */
@Component
public class JwtUtil {

    /** HMAC-SHA256 signing key derived from {@code gateway.jwt.secret}. */
    private final SecretKey key;

    /** Access token lifetime in seconds. */
    private final long accessTtl;

    /** Refresh token lifetime in seconds. */
    private final long refreshTtl;

    /** Secondary (re-auth) token lifetime in seconds. */
    private final long secondaryTtl;

    /**
     * Build the signing key and read token TTLs from the gateway configuration.
     *
     * @param props bound {@code gateway.*} properties; {@code jwt.secret} must be
     *              at least 32 bytes when UTF-8 encoded (validated at startup by
     *              {@code SecurityConfigValidator})
     */
    public JwtUtil(GatewayProps props) {
        GatewayProps.Jwt jwt = props.jwt();
        this.key = Keys.hmacShaKeyFor(jwt.secret().getBytes(StandardCharsets.UTF_8));
        this.accessTtl = jwt.accessTokenTtl();
        this.refreshTtl = jwt.refreshTokenTtl();
        this.secondaryTtl = jwt.secondaryTokenTtl();
    }

    /**
     * Issue a short-lived access token carrying identity and permissions.
     *
     * @param uid      subject identifier (the username, used for user lookup)
     * @param username display username claim
     * @param perms    permission code list embedded in the token
     * @return the compact, signed JWT string
     */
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

    /**
     * Issue a long-lived refresh token. Carries no permissions; it can only be
     * exchanged for a new access token via {@code /auth/refresh}.
     *
     * @param uid subject identifier (the username)
     * @return the compact, signed JWT string
     */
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

    /**
     * Issue a short-lived secondary token for sensitive operations.
     *
     * <p>Returned after a successful second-password verification; the client
     * then sends it in {@code X-Secondary-Token} on secondary-protected routes.
     *
     * @param uid subject identifier (the username)
     * @return the compact, signed JWT string
     */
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

    /**
     * Parse a token and verify its signature and expiry.
     *
     * @param token the compact JWT string
     * @return the verified claims payload
     * @throws JwtException if the signature is invalid, the token is malformed,
     *                      or it has expired
     */
    public Claims parse(String token) {
        return Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    /**
     * Extract the permission list from an access token's claims.
     *
     * @param claims parsed token claims
     * @return the embedded permission list; {@link List#of()} if absent or malformed
     */
    @SuppressWarnings("unchecked")
    public static List<String> perms(Claims claims) {
        Object v = claims.get("perms");
        return v instanceof List ? (List<String>) v : List.of();
    }

    /**
     * Extract the token kind from claims, defaulting to {@code "access"}.
     *
     * @param claims parsed token claims
     * @return the {@code type} claim value, or {@code "access"} when unset
     */
    public static String type(Claims claims) {
        Object v = claims.get("type");
        return v == null ? "access" : v.toString();
    }
}
