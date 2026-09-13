package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.security.NonceStore;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link AntiReplayFilter}: nonce uniqueness and timestamp skew.
 */
@ExtendWith(MockitoExtension.class)
class AntiReplayFilterTest {

    @Mock
    private WebFilterChain chain;
    @Mock
    private NonceStore nonceStore;

    private AntiReplayFilter filter;

    @BeforeEach
    void setUp() {
        GatewayProps.Security sec = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        filter = new AntiReplayFilter(new GatewayProps(null, sec, List.of()),
                nonceStore, new FilterResponses(new ObjectMapper()));
        lenient().when(chain.filter(any())).thenReturn(Mono.empty());
    }

    @Test
    void safeMethod_passesWithoutNonce() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void postMissingNonce_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/login").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(403, ex.getResponse().getStatusCode().value());
    }

    @Test
    void postInvalidTimestamp_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/login")
                        .header("X-Nonce", "n1")
                        .header("X-Timestamp", "not-a-number")
                        .build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void postStaleTimestamp_rejected() {
        String stale = String.valueOf(System.currentTimeMillis() - 400_000L);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/login")
                        .header("X-Nonce", "n1")
                        .header("X-Timestamp", stale)
                        .build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void postReplayedNonce_rejected() {
        when(nonceStore.checkAndMark(anyString(), anyLong())).thenReturn(Mono.just(false));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/login")
                        .header("X-Nonce", "n1")
                        .header("X-Timestamp", String.valueOf(System.currentTimeMillis()))
                        .build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void postFreshNonce_passes() {
        when(nonceStore.checkAndMark(anyString(), anyLong())).thenReturn(Mono.just(true));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/login")
                        .header("X-Nonce", "n1")
                        .header("X-Timestamp", String.valueOf(System.currentTimeMillis()))
                        .build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void disabled_passesThrough() {
        GatewayProps.Security disabled = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), false);
        AntiReplayFilter f = new AntiReplayFilter(new GatewayProps(null, disabled, List.of()),
                nonceStore, new FilterResponses(new ObjectMapper()));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/login").build());
        StepVerifier.create(f.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }
}
