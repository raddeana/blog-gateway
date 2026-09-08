package com.blog.gateway.filter;

import com.blog.gateway.common.FilterResponses;
import com.blog.gateway.common.constant.CharBlacklist;
import com.blog.gateway.common.constant.SecurityHeaders;
import com.blog.gateway.common.result.ResultCode;
import com.blog.gateway.config.GatewayProps;
import com.blog.gateway.security.CryptoUtil;
import com.blog.gateway.service.PermissionService;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferFactory;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpRequestDecorator;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.http.server.reactive.ServerHttpResponseDecorator;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.Set;

/**
 * Encryption / decryption filter.
 *
 * <p>Request side: for non-safe methods the body is read once, decrypted (if
 * {@code X-Encrypt:1} or the route marks {@code encrypt:true}), validated for
 * illegal characters, and re-exposed as a re-readable plain body for downstream
 * (proxy / controller).
 *
 * <p>Response side: when encryption is active, the response body is decorated so
 * the plaintext produced by the backend is AES-GCM encrypted before sending.
 */
@Component
public class CryptoFilter implements WebFilter, Ordered {

    private static final Set<HttpMethod> SAFE = Set.of(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.OPTIONS);
    private static final byte[] EMPTY = new byte[0];

    private final boolean enabled;
    private final CryptoUtil cryptoUtil;
    private final PermissionService permissionService;
    private final FilterResponses filterResponses;

    public CryptoFilter(GatewayProps props, CryptoUtil cryptoUtil,
                        PermissionService permissionService, FilterResponses filterResponses) {
        this.enabled = props.security() != null && props.security().enabled();
        this.cryptoUtil = cryptoUtil;
        this.permissionService = permissionService;
        this.filterResponses = filterResponses;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (!enabled) {
            return chain.filter(exchange);
        }
        String path = exchange.getRequest().getURI().getPath();
        boolean routeEnc = permissionService.routeEncrypts(path);
        boolean headerEnc = "1".equals(exchange.getRequest().getHeaders().getFirst(SecurityHeaders.X_ENCRYPT));
        boolean encrypt = routeEnc || headerEnc;

        HttpMethod method = exchange.getRequest().getMethod();
        boolean needBody = method != null && !SAFE.contains(method);

        if (needBody) {
            DataBufferFactory factory = exchange.getResponse().bufferFactory();
            return DataBufferUtils.join(exchange.getRequest().getBody())
                    .defaultIfEmpty(factory.wrap(EMPTY))
                    .flatMap(buffer -> {
                        byte[] raw = new byte[buffer.readableByteCount()];
                        buffer.read(raw);
                        DataBufferUtils.release(buffer);
                        byte[] plain;
                        if (encrypt && raw.length > 0) {
                            try {
                                plain = cryptoUtil.decryptB64(new String(raw, StandardCharsets.UTF_8));
                            } catch (Exception e) {
                                return filterResponses.reject(exchange, ResultCode.DECRYPT_FAILED, e.getMessage());
                            }
                        } else {
                            plain = raw;
                        }
                        if (plain.length > 0) {
                            String reason = CharBlacklist.detect(new String(plain, StandardCharsets.UTF_8));
                            if (reason != null) {
                                return filterResponses.reject(exchange, ResultCode.ILLEGAL_CHAR, reason);
                            }
                        }
                        exchange.getAttributes().put(SecurityHeaders.ATTR_PLAIN_BODY, plain);
                        ServerHttpRequest mutatedReq = decorateBody(exchange.getRequest(), plain, factory);
                        ServerWebExchange.Builder builder = exchange.mutate().request(mutatedReq);
                        if (encrypt) {
                            builder.response(decorateResponse(exchange.getResponse(), factory));
                            exchange.getAttributes().put(SecurityHeaders.ATTR_ENCRYPT_RESPONSE, true);
                        }
                        return chain.filter(builder.build());
                    });
        }

        // no request body (e.g. GET); only response encryption may apply
        if (encrypt) {
            DataBufferFactory factory = exchange.getResponse().bufferFactory();
            exchange.getAttributes().put(SecurityHeaders.ATTR_ENCRYPT_RESPONSE, true);
            return chain.filter(exchange.mutate()
                    .response(decorateResponse(exchange.getResponse(), factory))
                    .build());
        }
        return chain.filter(exchange);
    }

    /** Re-readable request body emitting the (decrypted) plain bytes. */
    private ServerHttpRequest decorateBody(ServerHttpRequest original, byte[] plain, DataBufferFactory factory) {
        return new ServerHttpRequestDecorator(original) {
            @Override
            public Flux<DataBuffer> getBody() {
                if (plain.length == 0) {
                    return Flux.empty();
                }
                return Flux.defer(() -> Flux.just(factory.wrap(plain)));
            }
        };
    }

    /** Response decorator that AES-encrypts the upstream plaintext body. */
    private ServerHttpResponse decorateResponse(ServerHttpResponse original, DataBufferFactory factory) {
        return new ServerHttpResponseDecorator(original) {
            @Override
            public Mono<Void> writeWith(Publisher<? extends DataBuffer> body) {
                return DataBufferUtils.join(body)
                        .defaultIfEmpty(factory.wrap(EMPTY))
                        .flatMap(buffer -> {
                            byte[] plain = new byte[buffer.readableByteCount()];
                            buffer.read(plain);
                            DataBufferUtils.release(buffer);
                            String cipher = cryptoUtil.encryptB64(plain);
                            byte[] out = cipher.getBytes(StandardCharsets.UTF_8);
                            getHeaders().setContentType(MediaType.TEXT_PLAIN);
                            getHeaders().setContentLength(out.length);
                            return super.writeWith(Mono.just(factory.wrap(out)));
                        });
            }
        };
    }

    @Override
    public int getOrder() {
        return -80;
    }
}
