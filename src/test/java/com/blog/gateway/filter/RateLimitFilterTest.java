package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.security.RateLimiter;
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
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link RateLimitFilter}: per-user / per-IP fixed-window limit.
 */
@ExtendWith(MockitoExtension.class)
class RateLimitFilterTest {

    @Mock
    private WebFilterChain chain;
    @Mock
    private RateLimiter rateLimiter;

    private RateLimitFilter filter;

    @BeforeEach
    void setUp() {
        GatewayProps.Security sec = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        filter = new RateLimitFilter(new GatewayProps(null, sec, List.of()),
                rateLimiter, new FilterResponses(new ObjectMapper()));
        lenient().when(chain.filter(any())).thenReturn(Mono.empty());
    }

    @Test
    void withinLimit_passes() {
        when(rateLimiter.allow(anyString(), anyInt(), anyInt())).thenReturn(Mono.just(true));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void overLimit_rejected() {
        when(rateLimiter.allow(anyString(), anyInt(), anyInt())).thenReturn(Mono.just(false));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(429, ex.getResponse().getStatusCode().value());
    }

    @Test
    void authenticatedUserUsesUidBucket() {
        when(rateLimiter.allow(anyString(), anyInt(), anyInt())).thenReturn(Mono.just(true));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        ex.getAttributes().put(SecurityHeaders.ATTR_USER_ID, "admin");
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(rateLimiter).allow(org.mockito.ArgumentMatchers.eq("gw:rl:u:admin"), anyInt(), anyInt());
    }

    @Test
    void anonymousUsesIpBucket() {
        when(rateLimiter.allow(anyString(), anyInt(), anyInt())).thenReturn(Mono.just(true));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list")
                        .header("X-Forwarded-For", "10.0.0.1").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(rateLimiter).allow(org.mockito.ArgumentMatchers.eq("gw:rl:ip:10.0.0.1"), anyInt(), anyInt());
    }

    @Test
    void rateLimitDisabled_passes() {
        GatewayProps.Security sec = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(false, 60, 120), true);
        RateLimitFilter f = new RateLimitFilter(new GatewayProps(null, sec, List.of()),
                rateLimiter, new FilterResponses(new ObjectMapper()));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        StepVerifier.create(f.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }
}
