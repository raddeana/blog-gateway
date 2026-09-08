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

    private static final String PREFIX = "gw:blacklist:";

    private final ReactiveStringRedisTemplate redis;

    public TokenBlacklist(ReactiveStringRedisTemplate redis) {
        this.redis = redis;
    }

    public Mono<Void> revoke(String jti, long remainingSeconds) {
        if (jti == null || remainingSeconds <= 0) {
            return Mono.empty();
        }
        return redis.opsForValue()
                .set(PREFIX + jti, "1", Duration.ofSeconds(remainingSeconds))
                .then();
    }

    public Mono<Boolean> isRevoked(String jti) {
        if (jti == null) {
            return Mono.just(false);
        }
        return redis.hasKey(PREFIX + jti)
                .defaultIfEmpty(false)
                .onErrorResume(e -> Mono.just(false));
    }
}
