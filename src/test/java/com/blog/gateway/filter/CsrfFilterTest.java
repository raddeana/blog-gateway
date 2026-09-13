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
import org.springframework.http.HttpCookie;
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
 * Unit tests for {@link CsrfFilter}: Origin allow-list and double-submit token.
 */
@ExtendWith(MockitoExtension.class)
class CsrfFilterTest {

    @Mock
    private WebFilterChain chain;

    private CsrfFilter filter;

    @BeforeEach
    void setUp() {
        GatewayProps.Security sec = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of("http://localhost:8080"),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        filter = new CsrfFilter(new GatewayProps(null, sec, List.of()),
                new FilterResponses(new ObjectMapper()));
        lenient().when(chain.filter(any())).thenReturn(Mono.empty());
    }

    @Test
    void safeMethod_passes() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void loginExempt_passes() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/login").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void postWithoutOriginAndCsrf_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/admin/create").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        // no Origin/Referer → originAllowed returns true, but double-submit check fails
        verify(chain, never()).filter(any());
        Assertions.assertEquals(403, ex.getResponse().getStatusCode().value());
    }

    @Test
    void postWithDisallowedOrigin_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/admin/create")
                        .header("Origin", "http://evil.com")
                        .build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void postWithCsrfMismatch_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/admin/create")
                        .header("Origin", "http://localhost:8080")
                        .header("X-CSRF-Token", "token-a")
                        .cookie(new HttpCookie("CSRF-TOKEN", "token-b"))
                        .build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void postWithMatchingCsrf_passes() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/admin/create")
                        .header("Origin", "http://localhost:8080")
                        .header("X-CSRF-Token", "same-token")
                        .cookie(new HttpCookie("CSRF-TOKEN", "same-token"))
                        .build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void postWithRefererAllowList_passesCsrfOrigin() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/admin/create")
                        .header("Referer", "http://localhost:8080/some/page")
                        .header("X-CSRF-Token", "same-token")
                        .cookie(new HttpCookie("CSRF-TOKEN", "same-token"))
                        .build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void disabled_passesThrough() {
        GatewayProps.Security disabled = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), false);
        CsrfFilter f = new CsrfFilter(new GatewayProps(null, disabled, List.of()),
                new FilterResponses(new ObjectMapper()));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/admin/create").build());
        StepVerifier.create(f.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }
}
