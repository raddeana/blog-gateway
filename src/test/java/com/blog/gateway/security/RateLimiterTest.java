package com.blog.gateway.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import reactor.core.publisher.Flux;
import reactor.test.StepVerifier;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link RateLimiter}.
 */
@ExtendWith(MockitoExtension.class)
class RateLimiterTest {

    @Mock
    private ReactiveStringRedisTemplate redis;

    private RateLimiter rateLimiter;

    @BeforeEach
    void setUp() {
        rateLimiter = new RateLimiter(redis);
    }

    @Test
    void allow_shouldReturnTrueWhenUnderLimit() {
        when(redis.execute(any(), anyList(), any(), any()))
                .thenReturn(Flux.just(1L));

        StepVerifier.create(rateLimiter.allow("gw:rl:uid:1", 60, 120))
                .expectNext(true)
                .verifyComplete();
    }

    @Test
    void allow_shouldReturnFalseWhenOverLimit() {
        when(redis.execute(any(), anyList(), any(), any()))
                .thenReturn(Flux.just(0L));

        StepVerifier.create(rateLimiter.allow("gw:rl:uid:1", 60, 120))
                .expectNext(false)
                .verifyComplete();
    }

    @Test
    void allow_shouldFailOpenOnRedisError() {
        when(redis.execute(any(), anyList(), any(), any()))
                .thenReturn(Flux.error(new RuntimeException("redis down")));

        StepVerifier.create(rateLimiter.allow("gw:rl:uid:1", 60, 120))
                .expectNext(true)
                .verifyComplete();
    }

    @Test
    void allow_shouldFailOpenWhenScriptReturnsNothing() {
        when(redis.execute(any(), anyList(), any(), any()))
                .thenReturn(Flux.empty());

        StepVerifier.create(rateLimiter.allow("gw:rl:uid:1", 60, 120))
                .expectNext(true)
                .verifyComplete();
    }
}
