package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.config.GatewayProps;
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
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link IllegalCharFilter}: path and query-parameter blacklist.
 */
@ExtendWith(MockitoExtension.class)
class IllegalCharFilterTest {

    @Mock
    private WebFilterChain chain;

    private IllegalCharFilter filter;

    @BeforeEach
    void setUp() {
        GatewayProps.Security sec = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of("http://localhost:8080"),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        GatewayProps props = new GatewayProps(null, sec, List.of());
        filter = new IllegalCharFilter(props, new FilterResponses(new ObjectMapper()));
        lenient().when(chain.filter(any())).thenReturn(Mono.empty());
    }

    @Test
    void cleanPathAndQuery_passes() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list?page=1&size=10").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void xssInQuery_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list?name=<script>alert(1)</script>").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(400, ex.getResponse().getStatusCode().value());
    }

    @Test
    void sqlInjectionInQuery_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list?id=1 or 1=1").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(400, ex.getResponse().getStatusCode().value());
    }

    @Test
    void xssInPath_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/<script>x</script>").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void nullByteInQuery_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list")
                        .queryParam("name", "abc\u0000def")
                        .build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void disabledChain_passesThrough() {
        GatewayProps.Security disabled = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), false);
        IllegalCharFilter f = new IllegalCharFilter(new GatewayProps(null, disabled, List.of()),
                new FilterResponses(new ObjectMapper()));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list?name=<script>x</script>").build());
        StepVerifier.create(f.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }
}
