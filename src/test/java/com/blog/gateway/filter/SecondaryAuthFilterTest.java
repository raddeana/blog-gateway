package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.service.PermissionService;
import com.blog.gateway.service.SecondaryAuthService;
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
 * Unit tests for {@link SecondaryAuthFilter}: step-up token enforcement.
 */
@ExtendWith(MockitoExtension.class)
class SecondaryAuthFilterTest {

    @Mock
    private WebFilterChain chain;
    @Mock
    private PermissionService permissionService;
    @Mock
    private SecondaryAuthService secondaryAuthService;

    private SecondaryAuthFilter filter;

    @BeforeEach
    void setUp() {
        GatewayProps.Security sec = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        filter = new SecondaryAuthFilter(new GatewayProps(null, sec, List.of()),
                permissionService, secondaryAuthService, new FilterResponses(new ObjectMapper()));
        lenient().when(chain.filter(any())).thenReturn(Mono.empty());
    }

    @Test
    void nonSecondaryRoute_passes() {
        when(permissionService.routeRequiresSecondary("/api/blog/list")).thenReturn(false);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void secondaryRouteWithoutUid_rejected() {
        when(permissionService.routeRequiresSecondary("/api/blog/admin")).thenReturn(true);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/admin").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(401, ex.getResponse().getStatusCode().value());
    }

    @Test
    void secondaryRouteWithoutToken_rejected() {
        when(permissionService.routeRequiresSecondary("/api/blog/admin")).thenReturn(true);
        when(secondaryAuthService.verify(null)).thenReturn(null);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/admin").build());
        ex.getAttributes().put(SecurityHeaders.ATTR_USER_ID, "admin");
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(403, ex.getResponse().getStatusCode().value());
    }

    @Test
    void secondaryRouteWithMismatchedToken_rejected() {
        when(permissionService.routeRequiresSecondary("/api/blog/admin")).thenReturn(true);
        when(secondaryAuthService.verify("other-token")).thenReturn("someone-else");
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/admin")
                        .header("X-Secondary-Token", "other-token").build());
        ex.getAttributes().put(SecurityHeaders.ATTR_USER_ID, "admin");
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void secondaryRouteWithMatchingToken_passes() {
        when(permissionService.routeRequiresSecondary("/api/blog/admin")).thenReturn(true);
        when(secondaryAuthService.verify("sec-token")).thenReturn("admin");
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/admin")
                        .header("X-Secondary-Token", "sec-token").build());
        ex.getAttributes().put(SecurityHeaders.ATTR_USER_ID, "admin");
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void disabled_passesThrough() {
        GatewayProps.Security disabled = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), false);
        SecondaryAuthFilter f = new SecondaryAuthFilter(new GatewayProps(null, disabled, List.of()),
                permissionService, secondaryAuthService, new FilterResponses(new ObjectMapper()));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/admin").build());
        StepVerifier.create(f.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }
}
