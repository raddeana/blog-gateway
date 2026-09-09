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

    /**
     * @param objectMapper the container-managed JSON mapper (consistent app-wide config)
     */
    public FilterResponses(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    /**
     * Reject with the result code's default message and HTTP status.
     *
     * @param exchange current exchange
     * @param rc       the result code
     * @return completion signal that writes the response
     */
    public Mono<Void> reject(ServerWebExchange exchange, ResultCode rc) {
        return reject(exchange, rc, rc.message(), defaultStatus(rc));
    }

    /**
     * Reject with a custom message and the result code's default HTTP status.
     *
     * @param exchange current exchange
     * @param rc       the result code
     * @param message  detail message for the body
     * @return completion signal that writes the response
     */
    public Mono<Void> reject(ServerWebExchange exchange, ResultCode rc, String message) {
        return reject(exchange, rc, message, defaultStatus(rc));
    }

    /**
     * Reject with an explicit code, message and HTTP status.
     *
     * @param exchange current exchange
     * @param rc       the result code
     * @param message  detail message for the body
     * @param status   HTTP status to set
     * @return completion signal that writes the response
     */
    public Mono<Void> reject(ServerWebExchange exchange, ResultCode rc, String message, HttpStatus status) {
        Result<Void> body = Result.fail(rc, message);
        return writeJson(exchange, body, status);
    }

    /**
     * Serialize a body to JSON and write it with the given status.
     *
     * @param exchange current exchange
     * @param body     object to serialize
     * @param status   HTTP status to set
     * @return completion signal; falls back to a generic 500 body on serialization error
     */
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

    /**
     * Map a result code to its conventional HTTP status.
     *
     * @param rc the result code
     * @return the matching HTTP status (400/401/403/404/409/429/500)
     */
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
