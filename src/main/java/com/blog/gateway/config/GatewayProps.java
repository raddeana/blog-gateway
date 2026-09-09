package com.blog.gateway.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * Root configuration for the gateway, bound from the {@code gateway.*} properties.
 *
 * <pre>
 * gateway:
 *   jwt:        {@link Jwt}
 *   security:   {@link Security}
 *   route-rules: List&lt;{@link RouteRule}&gt;
 * </pre>
 *
 * <p>User storage has been migrated to MySQL via R2DBC — see {@code spring.r2dbc.*}.
 */
@ConfigurationProperties(prefix = "gateway")
public record GatewayProps(
        Jwt jwt,
        Security security,
        List<RouteRule> routeRules
) {

    /**
     * JWT signing configuration.
     *
     * @param secret            HMAC signing secret (UTF-8 bytes, &ge; 32); validated at startup
     * @param accessTokenTtl    access token lifetime in seconds
     * @param refreshTokenTtl   refresh token lifetime in seconds
     * @param secondaryTokenTtl secondary (re-auth) token lifetime in seconds
     */
    public record Jwt(
            String secret,
            long accessTokenTtl,
            long refreshTokenTtl,
            long secondaryTokenTtl
    ) {}

    /**
     * Security module configuration.
     *
     * @param aesKey                    AES master key as 64-char hex (32 bytes)
     * @param rsaPrivateKey             Base64 DER (PKCS#8) RSA private key, or blank to disable
     * @param rsaPublicKey              Base64 DER (X.509) RSA public key, or blank to disable
     * @param signSecret                master secret for deriving per-user HMAC signing keys
     * @param replayTimestampSkewSeconds max allowed clock skew for {@code X-Timestamp}
     * @param nonceTtlSeconds           nonce retention window (replay protection)
     * @param csrfAllowedOrigins        whitelist of allowed Origin/Referer hosts for CSRF check
     * @param rateLimit                 rate-limit settings
     * @param enabled                   master switch for the whole security filter chain
     */
    public record Security(
            String aesKey,
            String rsaPrivateKey,
            String rsaPublicKey,
            String signSecret,
            long replayTimestampSkewSeconds,
            long nonceTtlSeconds,
            List<String> csrfAllowedOrigins,
            RateLimit rateLimit,
            boolean enabled
    ) {
        /**
         * Fixed-window rate-limit settings.
         *
         * @param enabled       whether rate limiting is active
         * @param windowSeconds window length in seconds
         * @param maxRequests   max requests allowed per identity per window
         */
        public record RateLimit(boolean enabled, int windowSeconds, int maxRequests) {}
    }

    /**
     * Path-pattern security rule (Ant-style, e.g. {@code /api/blog/admin/**}).
     *
     * @param pattern            Ant path pattern the rule applies to
     * @param requiredPermission permission code required; {@code null}/{@code *} means any authenticated user
     * @param secondary          whether a valid {@code X-Secondary-Token} is required
     * @param encrypt            whether the response body must be AES-encrypted
     */
    public record RouteRule(
            String pattern,
            String requiredPermission,
            boolean secondary,
            boolean encrypt
    ) {}
}
