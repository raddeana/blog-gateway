package com.blog.gateway.common.exception;

import com.blog.gateway.common.result.ResultCode;

/**
 * Business exception carrying a {@link ResultCode} and HTTP status.
 */
public class BizException extends RuntimeException {

    private final ResultCode resultCode;
    private final int httpStatus;

    public BizException(ResultCode resultCode) {
        this(resultCode, resultCode.message(), defaultHttpStatus(resultCode));
    }

    public BizException(ResultCode resultCode, String message) {
        this(resultCode, message, defaultHttpStatus(resultCode));
    }

    public BizException(ResultCode resultCode, String message, int httpStatus) {
        super(message);
        this.resultCode = resultCode;
        this.httpStatus = httpStatus;
    }

    public ResultCode resultCode() {
        return resultCode;
    }

    public int httpStatus() {
        return httpStatus;
    }

    private static int defaultHttpStatus(ResultCode rc) {
        return switch (rc) {
            case BAD_REQUEST, ILLEGAL_CHAR -> 400;
            case UNAUTHORIZED, TOKEN_EXPIRED, TOKEN_INVALID, TOKEN_REVOKED -> 401;
            case NO_PERMISSION, CSRF_INVALID, REPLAY_DETECTED, SIGNATURE_INVALID,
                 SECONDARY_AUTH_REQUIRED -> 403;
            case NOT_FOUND -> 404;
            case CONFLICT -> 409;
            case TOO_MANY_REQUESTS -> 429;
            default -> 500;
        };
    }
}
