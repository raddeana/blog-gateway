package com.blog.gateway.security;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Unit tests for {@link SignatureUtil}: HMAC key derivation, request signing,
 * verification and SHA-256 hashing.
 *
 * <p>Pure unit test — no Spring container, no Redis.
 */
class SignatureUtilTest {

    private SignatureUtil signatureUtil;
    private static final String SERVER_SECRET = "gateway-default-sign-secret-change-me";

    @BeforeEach
    void setUp() {
        signatureUtil = new SignatureUtil();
    }

    @Test
    void deriveKey_shouldBeDeterministic() {
        String k1 = signatureUtil.deriveKey(SERVER_SECRET, "admin");
        String k2 = signatureUtil.deriveKey(SERVER_SECRET, "admin");
        Assertions.assertEquals(k1, k2);
        Assertions.assertFalse(k1.isBlank());
    }

    @Test
    void deriveKey_shouldDifferByUid() {
        String k1 = signatureUtil.deriveKey(SERVER_SECRET, "admin");
        String k2 = signatureUtil.deriveKey(SERVER_SECRET, "reader");
        Assertions.assertNotEquals(k1, k2);
    }

    @Test
    void signAndVerify_shouldRoundTrip() {
        String key = signatureUtil.deriveKey(SERVER_SECRET, "admin");
        String bodyHash = signatureUtil.sha256Hex("{\"a\":1}".getBytes(StandardCharsets.UTF_8));

        String sig = signatureUtil.sign(key, "POST", "/api/blog", "1700000000000", "nonce-1", bodyHash);
        Assertions.assertTrue(signatureUtil.verify(sig, key, "POST", "/api/blog",
                "1700000000000", "nonce-1", bodyHash));
    }

    @Test
    void verify_shouldRejectTamperedSignature() {
        String key = signatureUtil.deriveKey(SERVER_SECRET, "admin");
        String bodyHash = signatureUtil.sha256Hex("{}".getBytes(StandardCharsets.UTF_8));
        String sig = signatureUtil.sign(key, "POST", "/api/blog", "1700000000000", "nonce-1", bodyHash);

        // tamper with the body hash
        Assertions.assertFalse(signatureUtil.verify(sig, key, "POST", "/api/blog",
                "1700000000000", "nonce-1", "deadbeef"));
    }

    @Test
    void verify_shouldRejectNullProvided() {
        String key = signatureUtil.deriveKey(SERVER_SECRET, "admin");
        Assertions.assertFalse(signatureUtil.verify(null, key, "POST", "/p", "1", "n", ""));
    }

    @Test
    void sign_shouldHandleNullBodyHashAsEmptyString() {
        String key = signatureUtil.deriveKey(SERVER_SECRET, "admin");
        String sig = signatureUtil.sign(key, "GET", "/api/blog/list", "1700000000000", "nonce-x", null);
        Assertions.assertTrue(signatureUtil.verify(sig, key, "GET", "/api/blog/list",
                "1700000000000", "nonce-x", null));
    }

    @Test
    void sha256Hex_shouldMatchKnownEmptyHash() throws Exception {
        String hex = signatureUtil.sha256Hex(new byte[0]);
        // SHA-256 of empty input
        String expected = bytesToHex(MessageDigest.getInstance("SHA-256").digest(new byte[0]));
        Assertions.assertEquals(expected, hex);
        Assertions.assertEquals(64, hex.length());
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
