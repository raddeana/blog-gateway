package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.security.CryptoUtil;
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
import org.springframework.http.MediaType;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link CryptoFilter}: request body decryption, illegal-char
 * check on decrypted body, and response encryption decoration.
 */
@ExtendWith(MockitoExtension.class)
class CryptoFilterTest {

    @Mock
    private WebFilterChain chain;
    @Mock
    private CryptoUtil cryptoUtil;
    @Mock
    private PermissionService permissionService;

    private CryptoFilter filter;

    @BeforeEach
    void setUp() {
        GatewayProps.Security sec = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        filter = new CryptoFilter(new GatewayProps(null, sec, List.of()),
                cryptoUtil, permissionService, new FilterResponses(new ObjectMapper()));
        lenient().when(chain.filter(any())).thenAnswer(inv -> Mono.empty());
    }

    @Test
    void getWithoutEncryption_passesThrough() {
        when(permissionService.routeEncrypts("/api/blog/list")).thenReturn(false);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/list").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
        Assertions.assertNull(ex.getAttributes().get(SecurityHeaders.ATTR_ENCRYPT_RESPONSE));
    }

    @Test
    void getWithEncryption_decoratesResponse() {
        when(permissionService.routeEncrypts("/api/blog/secret")).thenReturn(true);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/secret").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
        Assertions.assertEquals(Boolean.TRUE, ex.getAttributes().get(SecurityHeaders.ATTR_ENCRYPT_RESPONSE));
    }

    @Test
    void postPlainBody_passesAndCachesPlainBody() {
        when(permissionService.routeEncrypts("/api/blog/create")).thenReturn(false);
        String body = "{\"title\":\"hello\"}";
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/create")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(body));
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
        byte[] cached = (byte[]) ex.getAttributes().get(SecurityHeaders.ATTR_PLAIN_BODY);
        Assertions.assertNotNull(cached);
        Assertions.assertEquals(body, new String(cached, StandardCharsets.UTF_8));
    }

    @Test
    void postEncryptedBody_decryptsAndCaches() {
        when(permissionService.routeEncrypts("/api/blog/create")).thenReturn(false);
        String cipherText = "ciphertext-base64";
        String plain = "{\"title\":\"hello\"}";
        when(cryptoUtil.decryptB64(cipherText)).thenReturn(plain.getBytes(StandardCharsets.UTF_8));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/create")
                        .header("X-Encrypt", "1")
                        .contentType(MediaType.TEXT_PLAIN)
                        .body(cipherText));
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
        byte[] cached = (byte[]) ex.getAttributes().get(SecurityHeaders.ATTR_PLAIN_BODY);
        Assertions.assertEquals(plain, new String(cached, StandardCharsets.UTF_8));
    }

    @Test
    void postDecryptFailure_rejected() {
        when(permissionService.routeEncrypts("/api/blog/create")).thenReturn(false);
        when(cryptoUtil.decryptB64(anyString())).thenThrow(new IllegalStateException("bad padding"));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/create")
                        .header("X-Encrypt", "1")
                        .contentType(MediaType.TEXT_PLAIN)
                        .body("garbage"));
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(500, ex.getResponse().getStatusCode().value());
    }

    @Test
    void postIllegalCharInBody_rejected() {
        when(permissionService.routeEncrypts("/api/blog/create")).thenReturn(false);
        String body = "{\"title\":\"<script>alert(1)</script>\"}";
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/create")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(body));
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(400, ex.getResponse().getStatusCode().value());
    }

    @Test
    void postWithEncryption_decoratesResponse() {
        when(permissionService.routeEncrypts("/api/blog/secret")).thenReturn(true);
        String body = "{\"title\":\"x\"}";
        when(cryptoUtil.decryptB64(body)).thenReturn(body.getBytes(StandardCharsets.UTF_8));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/secret")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(body));
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
        Assertions.assertEquals(Boolean.TRUE, ex.getAttributes().get(SecurityHeaders.ATTR_ENCRYPT_RESPONSE));
    }

    @Test
    void disabled_passesThrough() {
        GatewayProps.Security disabled = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), false);
        CryptoFilter f = new CryptoFilter(new GatewayProps(null, disabled, List.of()),
                cryptoUtil, permissionService, new FilterResponses(new ObjectMapper()));
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/blog/secret").build());
        StepVerifier.create(f.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }
}
