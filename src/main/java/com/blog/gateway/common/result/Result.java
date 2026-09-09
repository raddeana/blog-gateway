package com.blog.gateway.common.result;

/**
 * Unified API response envelope.
 *
 * @param code    business code (see {@link ResultCode})
 * @param message human-readable message
 * @param data    payload
 */
public record Result<T>(int code, String message, T data) {

    /** @return a successful result carrying the given payload. */
    public static <T> Result<T> ok(T data) {
        return new Result<>(ResultCode.SUCCESS.code(), ResultCode.SUCCESS.message(), data);
    }

    /** @return a successful result with no payload. */
    public static <T> Result<T> ok() {
        return new Result<>(ResultCode.SUCCESS.code(), ResultCode.SUCCESS.message(), null);
    }

    /** @return a failed result using the code's default message and no payload. */
    public static <T> Result<T> fail(ResultCode rc) {
        return new Result<>(rc.code(), rc.message(), null);
    }

    /** @return a failed result with a custom detail message. */
    public static <T> Result<T> fail(ResultCode rc, String message) {
        return new Result<>(rc.code(), message, null);
    }

    /** @return a failed result with an explicit code and message. */
    public static <T> Result<T> fail(int code, String message) {
        return new Result<>(code, message, null);
    }
}
