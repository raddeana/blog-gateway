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
 * Unit tests for {@link NonceStore}: anti-replay nonce recording.
 */
@ExtendWith(MockitoExtension.class)
class NonceStoreTest {

    @Mock
    private ReactiveStringRedisTemplate redis;
    @Mock
    private ReactiveValueOperations<String, String> valueOps;

    private NonceStore nonceStore;

    @BeforeEach
    void setUp() {
        lenient().when(redis.opsForValue()).thenReturn(valueOps);
        nonceStore = new NonceStore(redis);
    }

    @Test
    void checkAndMark_shouldReturnFalseWhenNonceBlank() {
        StepVerifier.create(nonceStore.checkAndMark("", 600))
                .expectNext(false)
                .verifyComplete();
        StepVerifier.create(nonceStore.checkAndMark(null, 600))
                .expectNext(false)
                .verifyComplete();
        verify(valueOps, never()).setIfAbsent(any(), any(), any(Duration.class));
    }

    @Test
    void checkAndMark_shouldReturnTrueWhenFresh() {
        when(valueOps.setIfAbsent(eq("gw:nonce:n1"), eq("1"), any(Duration.class)))
                .thenReturn(Mono.just(true));

        StepVerifier.create(nonceStore.checkAndMark("n1", 600))
                .expectNext(true)
                .verifyComplete();

        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(valueOps).setIfAbsent(eq("gw:nonce:n1"), eq("1"), ttl.capture());
        Assertions.assertEquals(600, ttl.getValue().getSeconds());
    }

    @Test
    void checkAndMark_shouldReturnFalseWhenReplay() {
        when(valueOps.setIfAbsent(eq("gw:nonce:n1"), eq("1"), any(Duration.class)))
                .thenReturn(Mono.just(false));

        StepVerifier.create(nonceStore.checkAndMark("n1", 600))
                .expectNext(false)
                .verifyComplete();
    }

    @Test
    void checkAndMark_shouldFailClosedOnRedisError() {
        when(valueOps.setIfAbsent(eq("gw:nonce:n1"), eq("1"), any(Duration.class)))
                .thenReturn(Mono.error(new RuntimeException("redis down")));

        StepVerifier.create(nonceStore.checkAndMark("n1", 600))
                .expectNext(false)
                .verifyComplete();
    }
}
