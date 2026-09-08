package com.blog.gateway.common.result;

/**
 * Unified business result codes.
 */
public enum ResultCode {

    SUCCESS(200, "success"),

    BAD_REQUEST(400, "bad request"),
    UNAUTHORIZED(401, "unauthorized"),
    NO_PERMISSION(403, "no permission"),
    NOT_FOUND(404, "not found"),
    CONFLICT(409, "conflict"),
    TOO_MANY_REQUESTS(429, "too many requests"),

    INTERNAL_ERROR(500, "internal error"),

    // ---- security-specific ----
    ILLEGAL_CHAR(4001, "illegal character detected"),
    CSRF_INVALID(4002, "csrf token invalid"),
    REPLAY_DETECTED(4003, "replay request detected"),
    SIGNATURE_INVALID(4004, "request signature invalid"),
    TOKEN_EXPIRED(4005, "token expired"),
    TOKEN_INVALID(4006, "token invalid"),
    TOKEN_REVOKED(4007, "token revoked"),
    SECONDARY_AUTH_REQUIRED(4008, "secondary authentication required"),
    DECRYPT_FAILED(4009, "decrypt failed"),
    ENCRYPT_FAILED(4010, "encrypt failed"),
    ACCOUNT_LOCKED(4011, "account locked");

    private final int code;
    private final String message;

    ResultCode(int code, String message) {
        this.code = code;
        this.message = message;
    }

    public int code() {
        return code;
    }

    public String message() {
        return message;
    }
}
