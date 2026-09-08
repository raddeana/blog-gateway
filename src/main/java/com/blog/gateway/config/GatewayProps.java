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
 *   users:      List&lt;{@link DemoUser}&gt;   (demo only)
 * </pre>
 */
@ConfigurationProperties(prefix = "gateway")
public record GatewayProps(
        Jwt jwt,
        Security security,
        List<RouteRule> routeRules,
        List<DemoUser> users
) {

    /** JWT signing configuration. */
    public record Jwt(
            String secret,
            long accessTokenTtl,
            long refreshTokenTtl,
            long secondaryTokenTtl
    ) {}

    /** Security module configuration. */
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
        public record RateLimit(boolean enabled, int windowSeconds, int maxRequests) {}
    }

    /** Path-pattern security rule (Ant-style, e.g. {@code /api/blog/admin/**}). */
    public record RouteRule(
            String pattern,
            String requiredPermission,
            boolean secondary,
            boolean encrypt
    ) {}

    /** Demo user (in-memory). Replace with a user service / DB in production. */
    public record DemoUser(
            String username,
            String password,
            List<String> permissions
    ) {}
}
