package com.blog.gateway.common;

import com.blog.gateway.common.result.Result;
import com.blog.gateway.common.result.ResultCode;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;

/**
 * Helper for reactive filters to short-circuit a request with a JSON {@link Result}
 * body and the appropriate HTTP status.
 *
 * <p>Managed as a Spring bean so it uses the container-configured {@link ObjectMapper}
 * (consistent date/format/empty-value strategies across the application) instead of
 * a hand-rolled static instance.
 */
@Component
public class FilterResponses {

    private static final Logger log = LoggerFactory.getLogger(FilterResponses.class);

    private final ObjectMapper objectMapper;

    public FilterResponses(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public Mono<Void> reject(ServerWebExchange exchange, ResultCode rc) {
        return reject(exchange, rc, rc.message(), defaultStatus(rc));
    }

    public Mono<Void> reject(ServerWebExchange exchange, ResultCode rc, String message) {
        return reject(exchange, rc, message, defaultStatus(rc));
    }

    public Mono<Void> reject(ServerWebExchange exchange, ResultCode rc, String message, HttpStatus status) {
        Result<Void> body = Result.fail(rc, message);
        return writeJson(exchange, body, status);
    }

    public Mono<Void> writeJson(ServerWebExchange exchange, Object body, HttpStatus status) {
        byte[] bytes;
        try {
            bytes = objectMapper.writeValueAsBytes(body);
        } catch (JsonProcessingException e) {
            log.error("serialize response failed", e);
            bytes = ("{\"code\":500,\"message\":\"serialize error\"}").getBytes(StandardCharsets.UTF_8);
        }
        exchange.getResponse().setStatusCode(status);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        exchange.getResponse().getHeaders().setContentLength(bytes.length);
        DataBuffer buffer = exchange.getResponse().bufferFactory().wrap(bytes);
        return exchange.getResponse().writeWith(Mono.just(buffer));
    }

    private static HttpStatus defaultStatus(ResultCode rc) {
        return switch (rc) {
            case BAD_REQUEST, ILLEGAL_CHAR -> HttpStatus.BAD_REQUEST;
            case UNAUTHORIZED, TOKEN_EXPIRED, TOKEN_INVALID, TOKEN_REVOKED -> HttpStatus.UNAUTHORIZED;
            case NO_PERMISSION, CSRF_INVALID, REPLAY_DETECTED, SIGNATURE_INVALID,
                 SECONDARY_AUTH_REQUIRED -> HttpStatus.FORBIDDEN;
            case NOT_FOUND -> HttpStatus.NOT_FOUND;
            case CONFLICT -> HttpStatus.CONFLICT;
            case TOO_MANY_REQUESTS -> HttpStatus.TOO_MANY_REQUESTS;
            default -> HttpStatus.INTERNAL_SERVER_ERROR;
        };
    }
}
