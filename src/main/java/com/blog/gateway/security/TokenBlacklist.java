package com.blog.gateway.security;

import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.Duration;

/**
 * Revoked JWT store. Logout writes the token's {@code jti} here with a TTL equal to
 * the token's remaining lifetime; {@link com.blog.gateway.filter.JwtAuthFilter}
 * consults this to reject revoked-but-unexpired tokens.
 */
@Component
public class TokenBlacklist {

    /** Redis key prefix for revoked token jtis. */
    private static final String PREFIX = "gw:blacklist:";

    private final ReactiveStringRedisTemplate redis;

    /**
     * @param redis reactive Redis template for storing blacklist entries
     */
    public TokenBlacklist(ReactiveStringRedisTemplate redis) {
        this.redis = redis;
    }

    /**
     * Revoke a token by storing its jti until the token would naturally expire.
     *
     * @param jti              the token's unique id claim
     * @param remainingSeconds seconds until the token's expiry (used as TTL)
     * @return completion signal; empty when {@code jti} is null or already expired
     */
    public Mono<Void> revoke(String jti, long remainingSeconds) {
        if (jti == null || remainingSeconds <= 0) {
            return Mono.empty();
        }
        return redis.opsForValue()
                .set(PREFIX + jti, "1", Duration.ofSeconds(remainingSeconds))
                .then();
    }

    /**
     * Check whether a token has been revoked (logged out).
     *
     * @param jti the token's unique id claim
     * @return {@code true} if the jti is in the blacklist; fails open to
     *         {@code false} on Redis errors so an outage does not block all traffic
     */
    public Mono<Boolean> isRevoked(String jti) {
        if (jti == null) {
            return Mono.just(false);
        }
        return redis.hasKey(PREFIX + jti)
                .defaultIfEmpty(false)
                .onErrorResume(e -> Mono.just(false));
    }
}
