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
     */
    public String deriveKey(String serverSecret, String uid) {
        byte[] raw = hmac(serverSecret.getBytes(StandardCharsets.UTF_8), uid.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(raw);
    }

    /**
     * Compute the request signature.
     */
    public String sign(String signKeyB64, String method, String path,
                       String timestamp, String nonce, String bodySha256Hex) {
        String payload = String.join("\n",
                method, path, timestamp, nonce, bodySha256Hex == null ? "" : bodySha256Hex);
        byte[] key = Base64.getDecoder().decode(signKeyB64);
        byte[] mac = hmac(key, payload.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(mac);
    }

    public boolean verify(String providedB64, String signKeyB64, String method, String path,
                          String timestamp, String nonce, String bodySha256Hex) {
        String expected = sign(signKeyB64, method, path, timestamp, nonce, bodySha256Hex);
        return constantTimeEquals(providedB64, expected);
    }

    public String sha256Hex(byte[] data) {
        byte[] digest = sha256(data);
        return toHex(digest);
    }

    private byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC_SHA256);
            mac.init(new SecretKeySpec(key, HMAC_SHA256));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC init failed", e);
        }
    }

    private byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 init failed", e);
        }
    }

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

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
