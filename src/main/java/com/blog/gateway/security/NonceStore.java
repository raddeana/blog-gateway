package com.blog.gateway.security;

import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.Duration;

/**
 * Anti-replay nonce store backed by Redis {@code SET NX EX}.
 *
 * <p>Each request carries a unique nonce; the first seen succeeds, subsequent
 * identical nonces are rejected as replay within the TTL window.
 */
@Component
public class NonceStore {

    /** Redis key prefix for seen nonces. */
    private static final String PREFIX = "gw:nonce:";

    private final ReactiveStringRedisTemplate redis;

    /**
     * @param redis reactive Redis template for the nonce set
     */
    public NonceStore(ReactiveStringRedisTemplate redis) {
        this.redis = redis;
    }

    /**
     * Atomically record a nonce if it has not been seen before.
     *
     * @param nonce      the client-supplied {@code X-Nonce} value
     * @param ttlSeconds how long to remember the nonce (the replay window)
     * @return {@code true} if the nonce is fresh (recorded), {@code false} if it
     *         already existed (i.e. replay); fails closed to {@code false} on
     *         blank nonce or Redis errors
     */
    public Mono<Boolean> checkAndMark(String nonce, long ttlSeconds) {
        if (nonce == null || nonce.isBlank()) {
            return Mono.just(false);
        }
        return redis.opsForValue()
                .setIfAbsent(PREFIX + nonce, "1", Duration.ofSeconds(ttlSeconds))
                .map(Boolean::booleanValue)
                .defaultIfEmpty(false)
                .onErrorResume(e -> Mono.just(false));
    }
}
