package com.blog.gateway.security;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.ReactiveValueOperations;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link TokenBlacklist}.
 *
 * <p>{@link ReactiveStringRedisTemplate} is mocked; tests verify key prefixing,
 * TTL handling, null guards and fail-open behaviour on Redis errors.
 */
@ExtendWith(MockitoExtension.class)
class TokenBlacklistTest {

    @Mock
    private ReactiveStringRedisTemplate redis;
    @Mock
    private ReactiveValueOperations<String, String> valueOps;

    private TokenBlacklist tokenBlacklist;

    @BeforeEach
    void setUp() {
        lenient().when(redis.opsForValue()).thenReturn(valueOps);
        tokenBlacklist = new TokenBlacklist(redis);
    }

    @Test
    void revoke_shouldSkipWhenJtiIsNull() {
        StepVerifier.create(tokenBlacklist.revoke(null, 100))
                .verifyComplete();
        verify(valueOps, never()).set(any(), any(), any(Duration.class));
    }

    @Test
    void revoke_shouldSkipWhenRemainingSecondsNotPositive() {
        StepVerifier.create(tokenBlacklist.revoke("jti-1", 0))
                .verifyComplete();
        StepVerifier.create(tokenBlacklist.revoke("jti-1", -5))
                .verifyComplete();
        verify(valueOps, never()).set(any(), any(), any(Duration.class));
    }

    @Test
    void revoke_shouldStoreJtiWithCorrectTtl() {
        when(valueOps.set(eq("gw:blacklist:jti-1"), eq("1"), any(Duration.class)))
                .thenReturn(Mono.just(true));

        StepVerifier.create(tokenBlacklist.revoke("jti-1", 300))
                .verifyComplete();

        ArgumentCaptor<Duration> ttlCaptor = ArgumentCaptor.forClass(Duration.class);
        verify(valueOps).set(eq("gw:blacklist:jti-1"), eq("1"), ttlCaptor.capture());
        Assertions.assertEquals(300, ttlCaptor.getValue().getSeconds());
    }

    @Test
    void isRevoked_shouldReturnFalseWhenJtiIsNull() {
        StepVerifier.create(tokenBlacklist.isRevoked(null))
                .expectNext(false)
                .verifyComplete();
    }

    @Test
    void isRevoked_shouldReturnTrueWhenKeyExists() {
        when(redis.hasKey("gw:blacklist:jti-1")).thenReturn(Mono.just(true));

        StepVerifier.create(tokenBlacklist.isRevoked("jti-1"))
                .expectNext(true)
                .verifyComplete();
    }

    @Test
    void isRevoked_shouldReturnFalseWhenKeyAbsent() {
        when(redis.hasKey("gw:blacklist:jti-1")).thenReturn(Mono.just(false));

        StepVerifier.create(tokenBlacklist.isRevoked("jti-1"))
                .expectNext(false)
                .verifyComplete();
    }

    @Test
    void isRevoked_shouldFailOpenOnRedisError() {
        when(redis.hasKey("gw:blacklist:jti-1"))
                .thenReturn(Mono.error(new RuntimeException("redis down")));

        StepVerifier.create(tokenBlacklist.isRevoked("jti-1"))
                .expectNext(false)
                .verifyComplete();
    }
}
