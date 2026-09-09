package com.blog.gateway.security;

import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.List;

/**
 * Fixed-window rate limiter backed by an atomic Redis Lua script
 * (INCR + conditional EXPIRE).
 */
@Component
public class RateLimiter {

    /**
     * Lua script: INCR the bucket, set EXPIRE on first hit, and return 1 if under
     * the limit, 0 if over. Executed atomically server-side.
     */
    private static final DefaultRedisScript<Long> SCRIPT = new DefaultRedisScript<>(
            """
            local c = redis.call('INCR', KEYS[1])
            if c == 1 then
              redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
            end
            if c > tonumber(ARGV[2]) then
              return 0
            else
              return 1
            end
            """,
            Long.class
    );

    private final ReactiveStringRedisTemplate redis;

    /**
     * @param redis reactive Redis template used to run the rate-limit Lua script
     */
    public RateLimiter(ReactiveStringRedisTemplate redis) {
        this.redis = redis;
    }

    /**
     * Check whether a request is within the rate limit for a bucket.
     *
     * @param key           rate-limit bucket key (e.g. {@code gw:rl:uid:123})
     * @param windowSeconds fixed window length in seconds
     * @param maxRequests   max requests allowed within the window
     * @return {@code true} if the request is allowed, {@code false} if exceeded;
     *         fails open to {@code true} on Redis errors so an outage does not
     *         block all traffic
     */
    public Mono<Boolean> allow(String key, int windowSeconds, int maxRequests) {
        return Flux.from(redis.execute(SCRIPT,
                        List.of(key),
                        String.valueOf(windowSeconds), String.valueOf(maxRequests)))
                .next()
                .map(r -> r != null && r == 1L)
                .defaultIfEmpty(true)
                .onErrorResume(e -> Mono.just(true)); // fail-open on Redis error
    }
}
