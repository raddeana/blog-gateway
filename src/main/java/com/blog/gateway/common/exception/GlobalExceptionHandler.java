package com.blog.gateway.common.exception;

import com.blog.gateway.common.result.Result;
import com.blog.gateway.common.result.ResultCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.bind.support.WebExchangeBindException;

/**
 * Global exception handler for reactive controllers (auth endpoints).
 * <p>Gateway filters reject requests directly (write JSON + set status) rather than
 * throwing; this handler mainly covers the auth controller path.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    /**
     * Handle business exceptions, preserving their result code and HTTP status.
     *
     * @param ex the business exception
     * @return a response entity with the matching status and a failed result body
     */
    @ExceptionHandler(BizException.class)
    public ResponseEntity<Result<Void>> handleBiz(BizException ex) {
        return ResponseEntity.status(ex.httpStatus())
                .body(Result.fail(ex.resultCode(), ex.getMessage()));
    }

    /**
     * Handle bean-validation failures (e.g. blank required fields).
     *
     * @param ex the bind exception
     * @return a 400 response naming the first invalid field
     */
    @ExceptionHandler(WebExchangeBindException.class)
    public ResponseEntity<Result<Void>> handleBind(WebExchangeBindException ex) {
        String msg = ex.getFieldErrors().stream()
                .findFirst()
                .map(e -> e.getField() + ": " + e.getDefaultMessage())
                .orElse("invalid request");
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Result.fail(ResultCode.BAD_REQUEST, msg));
    }

    /**
     * Handle illegal-argument exceptions as bad requests.
     *
     * @param ex the illegal argument exception
     * @return a 400 response with the exception message
     */
    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Result<Void>> handleIllegal(IllegalArgumentException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Result.fail(ResultCode.BAD_REQUEST, ex.getMessage()));
    }

    /**
     * Fallback handler for any unexpected error.
     *
     * @param ex the uncaught exception
     * @return a 500 response; the error is logged server-side
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<Result<Void>> handleOther(Exception ex) {
        log.error("unexpected error", ex);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(Result.fail(ResultCode.INTERNAL_ERROR, ex.getMessage()));
    }
}
