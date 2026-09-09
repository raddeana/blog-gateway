package com.blog.gateway.common.exception;

import com.blog.gateway.common.result.ResultCode;

/**
 * Business exception carrying a {@link ResultCode} and HTTP status.
 */
public class BizException extends RuntimeException {

    /** The business result code carried by this exception. */
    private final ResultCode resultCode;

    /** The HTTP status to return to the client. */
    private final int httpStatus;

    /**
     * @param resultCode the result code (message and HTTP status derived from it)
     */
    public BizException(ResultCode resultCode) {
        this(resultCode, resultCode.message(), defaultHttpStatus(resultCode));
    }

    /**
     * @param resultCode the result code
     * @param message    custom detail message
     */
    public BizException(ResultCode resultCode, String message) {
        this(resultCode, message, defaultHttpStatus(resultCode));
    }

    /**
     * @param resultCode the result code
     * @param message    custom detail message
     * @param httpStatus explicit HTTP status
     */
    public BizException(ResultCode resultCode, String message, int httpStatus) {
        super(message);
        this.resultCode = resultCode;
        this.httpStatus = httpStatus;
    }

    /** @return the carried result code. */
    public ResultCode resultCode() {
        return resultCode;
    }

    /** @return the HTTP status to return. */
    public int httpStatus() {
        return httpStatus;
    }

    /**
     * Map a result code to its conventional HTTP status.
     *
     * @param rc the result code
     * @return the matching status code (400/401/403/404/409/429/500)
     */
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
