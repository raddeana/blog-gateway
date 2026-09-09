package com.blog.gateway.common.constant;

/**
 * HTTP header / attribute names shared by the security filter chain and clients.
 */
public final class SecurityHeaders {

    /** Utility class; not instantiable. */
    private SecurityHeaders() {}

    // ---- auth ----
    public static final String AUTHORIZATION = "Authorization";
    public static final String BEARER_PREFIX = "Bearer ";
    public static final String X_CSRF_TOKEN = "X-CSRF-Token";
    public static final String CSRF_COOKIE = "CSRF-TOKEN";

    // ---- anti-replay ----
    public static final String X_NONCE = "X-Nonce";
    public static final String X_TIMESTAMP = "X-Timestamp";

    // ---- anti-tamper ----
    public static final String X_SIGNATURE = "X-Signature";

    // ---- crypto ----
    public static final String X_ENCRYPT = "X-Encrypt";
    public static final String X_DATA_KEY = "X-Data-Key";   // RSA-wrapped AES key (base64)

    // ---- secondary auth ----
    public static final String X_SECONDARY_TOKEN = "X-Secondary-Token";

    // ---- exchange attributes (set by filters, consumed by later filters) ----
    public static final String ATTR_USER_ID = "gw.userId";
    public static final String ATTR_USERNAME = "gw.username";
    public static final String ATTR_PERMS = "gw.perms";
    public static final String ATTR_DECRYPTED = "gw.decrypted";
    public static final String ATTR_ENCRYPT_RESPONSE = "gw.encryptResponse";
    public static final String ATTR_SIGN_KEY = "gw.signKey";
    public static final String ATTR_PLAIN_BODY = "gw.plainBody"; // byte[] of decrypted/plain body
    public static final String ATTR_ROUTE_ID = "gw.routeId";
    public static final String ATTR_SKIP_PROXY = "gw.skipProxy"; // auth endpoints served locally
}
