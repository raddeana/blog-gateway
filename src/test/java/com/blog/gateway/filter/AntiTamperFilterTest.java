package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.security.SignatureUtil;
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

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link AntiTamperFilter}: HMAC-SHA256 request signature check.
 */
@ExtendWith(MockitoExtension.class)
class AntiTamperFilterTest {

    @Mock
    private WebFilterChain chain;
    @Mock
    private SignatureUtil signatureUtil;

    private AntiTamperFilter filter;

    @BeforeEach
    void setUp() {
        GatewayProps.Security sec = new GatewayProps.Security(
                "aes", "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true);
        filter = new AntiTamperFilter(new GatewayProps(null, sec, List.of()),
                signatureUtil, new FilterResponses(new ObjectMapper()));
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
    void unauthenticatedPost_passes() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/login").build());
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void missingSignKey_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/create").build());
        ex.getAttributes().put(SecurityHeaders.ATTR_USER_ID, "admin");
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
        Assertions.assertEquals(403, ex.getResponse().getStatusCode().value());
    }

    @Test
    void missingSignatureHeader_rejected() {
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/create").build());
        ex.getAttributes().put(SecurityHeaders.ATTR_USER_ID, "admin");
        ex.getAttributes().put(SecurityHeaders.ATTR_SIGN_KEY, "derivedKey");
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }

    @Test
    void validSignature_passes() {
        when(signatureUtil.sha256Hex(any(byte[].class))).thenReturn("hash");
        when(signatureUtil.verify(anyString(), anyString(), anyString(), anyString(),
                anyString(), anyString(), anyString())).thenReturn(true);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/create")
                        .header("X-Signature", "sig")
                        .header("X-Timestamp", "123")
                        .header("X-Nonce", "n1")
                        .build());
        ex.getAttributes().put(SecurityHeaders.ATTR_USER_ID, "admin");
        ex.getAttributes().put(SecurityHeaders.ATTR_SIGN_KEY, "derivedKey");
        ex.getAttributes().put(SecurityHeaders.ATTR_PLAIN_BODY, "{}".getBytes(StandardCharsets.UTF_8));
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain).filter(any());
    }

    @Test
    void invalidSignature_rejected() {
        when(signatureUtil.sha256Hex(any(byte[].class))).thenReturn("hash");
        when(signatureUtil.verify(anyString(), anyString(), anyString(), anyString(),
                anyString(), anyString(), anyString())).thenReturn(false);
        MockServerWebExchange ex = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/blog/create")
                        .header("X-Signature", "bad-sig")
                        .header("X-Timestamp", "123")
                        .header("X-Nonce", "n1")
                        .build());
        ex.getAttributes().put(SecurityHeaders.ATTR_USER_ID, "admin");
        ex.getAttributes().put(SecurityHeaders.ATTR_SIGN_KEY, "derivedKey");
        ex.getAttributes().put(SecurityHeaders.ATTR_PLAIN_BODY, "{}".getBytes(StandardCharsets.UTF_8));
        StepVerifier.create(filter.filter(ex, chain)).verifyComplete();
        verify(chain, never()).filter(any());
    }
}
