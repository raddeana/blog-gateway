package com.blog.gateway.security;

import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

/**
 * HMAC-SHA256 request signing and per-user key derivation.
 *
 * <p>Signature string format (newline-delimited):
 * <pre>method\npath\ntimestamp\nnonce\nsha256(body)</pre>
 */
@Component
public class SignatureUtil {

    private static final String HMAC_SHA256 = "HmacSHA256";

    /**
     * Derive a per-user signing key from the server master secret and user id,
     * so the JWT need not carry it. Returned as Base64 for client usage.
     *
     * @param serverSecret the global {@code gateway.security.sign-secret} value
     * @param uid          the user identifier (JWT subject)
     * @return Base64-encoded per-user HMAC key
     */
    public String deriveKey(String serverSecret, String uid) {
        byte[] raw = hmac(serverSecret.getBytes(StandardCharsets.UTF_8), uid.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(raw);
    }

    /**
     * Compute the HMAC-SHA256 signature of a request.
     *
     * <p>The signed payload is the newline-joined string
     * {@code method\npath\ntimestamp\nnonce\nbodySha256Hex} (empty string when
     * the body hash is null).
     *
     * @param signKeyB64    the per-user Base64 signing key (from {@link #deriveKey})
     * @param method        HTTP method (e.g. {@code POST})
     * @param path          request path
     * @param timestamp     {@code X-Timestamp} value (milliseconds)
     * @param nonce         {@code X-Nonce} value
     * @param bodySha256Hex lowercase hex SHA-256 of the raw request body
     * @return the Base64 signature to compare against {@code X-Signature}
     */
    public String sign(String signKeyB64, String method, String path,
                       String timestamp, String nonce, String bodySha256Hex) {
        String payload = String.join("\n",
                method, path, timestamp, nonce, bodySha256Hex == null ? "" : bodySha256Hex);
        byte[] key = Base64.getDecoder().decode(signKeyB64);
        byte[] mac = hmac(key, payload.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(mac);
    }

    /**
     * Verify a request signature using a constant-time comparison.
     *
     * @param providedB64   the {@code X-Signature} value supplied by the client
     * @param signKeyB64    the per-user Base64 signing key
     * @param method        HTTP method
     * @param path          request path
     * @param timestamp     {@code X-Timestamp} value
     * @param nonce         {@code X-Nonce} value
     * @param bodySha256Hex lowercase hex SHA-256 of the raw body
     * @return {@code true} if the signature matches exactly
     */
    public boolean verify(String providedB64, String signKeyB64, String method, String path,
                          String timestamp, String nonce, String bodySha256Hex) {
        String expected = sign(signKeyB64, method, path, timestamp, nonce, bodySha256Hex);
        return constantTimeEquals(providedB64, expected);
    }

    /**
     * Compute the lowercase hex SHA-256 digest of data (used for the body hash).
     *
     * @param data raw bytes (may be empty)
     * @return 64-char lowercase hex string
     */
    public String sha256Hex(byte[] data) {
        byte[] digest = sha256(data);
        return toHex(digest);
    }

    /**
     * Compute a raw HMAC-SHA256 over {@code data} with {@code key}.
     *
     * @param key  HMAC key bytes
     * @param data message bytes
     * @return the raw MAC bytes
     * @throws IllegalStateException if the MAC cannot be initialized
     */
    private byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC_SHA256);
            mac.init(new SecretKeySpec(key, HMAC_SHA256));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC init failed", e);
        }
    }

    /**
     * Compute the raw SHA-256 digest of data.
     *
     * @param data raw bytes
     * @return the 32-byte digest
     * @throws IllegalStateException if SHA-256 is unavailable
     */
    private byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 init failed", e);
        }
    }

    /**
     * Compare two strings in constant time to avoid timing side-channels.
     *
     * @param a first string (may be {@code null})
     * @param b second string (may be {@code null})
     * @return {@code true} if both are non-null and byte-identical
     */
    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        byte[] ab = a.getBytes(StandardCharsets.UTF_8);
        byte[] bb = b.getBytes(StandardCharsets.UTF_8);
        if (ab.length != bb.length) {
            return false;
        }
        int r = 0;
        for (int i = 0; i < ab.length; i++) {
            r |= ab[i] ^ bb[i];
        }
        return r == 0;
    }

    /**
     * Convert a byte array to a lowercase hex string.
     *
     * @param bytes raw bytes
     * @return lowercase hex string (two chars per byte)
     */
    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
