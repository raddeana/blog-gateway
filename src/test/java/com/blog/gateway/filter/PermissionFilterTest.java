package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.service.PermissionService;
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
 * Unit tests for {@link PermissionFilter}: route-level authorization.
 */
@ExtendWith(MockitoExtension.class)
class PermissionFilterTest {

    @Mock
    private WebFilterChain chain;
    @Mock
    private PermissionService permissionService;

    private PermissionFilter filter;

    @BeforeEach
    void setUp() {
        GatewayProps.Security sec = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        filter = new PermissionFilter(new GatewayProps(null, sec, List.of()),
                permissionService, new FilterResponses(new ObjectMapper()));
        lenient().when(chain.filter(any())).thenReturn(Mono.empty());
    }

    @Test
    void noPermissionRequired_passes() {
        when(permissionService.requiredPermission("/api/public")).thenReturn(null);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/public").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void userHasPermission_passes() {
        when(permissionService.requiredPermission("/api/blog/list")).thenReturn("blog:read");
        when(permissionService.hasPermission(List.of("blog:read"), "blog:read")).thenReturn(true);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        ex.getAttributes().put(SecurityHeaders.ATTR_PERMS, List.of("blog:read"));
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void userLacksPermission_rejected() {
        when(permissionService.requiredPermission("/api/blog/admin")).thenReturn("blog:manage");
        when(permissionService.hasPermission(List.of("blog:read"), "blog:manage")).thenReturn(false);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/admin").build());
        ex.getAttributes().put(SecurityHeaders.ATTR_PERMS, List.of("blog:read"));
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(403, ex.getResponse().getStatusCode().value());
    }

    @Test
    void noPermsAttribute_rejected() {
        when(permissionService.requiredPermission("/api/blog/admin")).thenReturn("blog:manage");
        when(permissionService.hasPermission(List.of(), "blog:manage")).thenReturn(false);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/admin").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void disabled_passesThrough() {
        GatewayProps.Security disabled = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), false);
        PermissionFilter f = new PermissionFilter(new GatewayProps(null, disabled, List.of()),
                permissionService, new FilterResponses(new ObjectMapper()));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/admin").build());
        StepVerifier.create(f.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }
}
