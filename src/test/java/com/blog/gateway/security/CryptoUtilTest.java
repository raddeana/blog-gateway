package com.blog.gateway.security;

import com.blog.gateway.config.GatewayProps;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Unit tests for {@link CryptoUtil}: AES-GCM encrypt/decrypt round-trip and
 * tamper detection. RSA path is disabled (placeholder keys in config).
 *
 * <p>Pure unit test — no Spring container.
 */
class CryptoUtilTest {

    private static final String AES_KEY_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private CryptoUtil cryptoUtil;

    @BeforeEach
    void setUp() {
        GatewayProps.Security security = new GatewayProps.Security(
                AES_KEY_HEX,
                "demo-private-key", // placeholder → RSA disabled
                "demo-public-key",
                "sign-secret",
                300, 600,
                List.of("http://localhost:8080"),
                new GatewayProps.Security.RateLimit(true, 60, 120),
                true
        );
        GatewayProps props = new GatewayProps(null, security, null);
        cryptoUtil = new CryptoUtil(props);
    }

    @Test
    void encryptDecrypt_shouldRoundTrip() {
        byte[] plaintext = "hello gateway".getBytes(StandardCharsets.UTF_8);
        String b64 = cryptoUtil.encryptB64(plaintext);
        byte[] decrypted = cryptoUtil.decryptB64(b64);

        Assertions.assertArrayEquals(plaintext, decrypted);
    }

    @Test
    void encryptDecrypt_shouldHandleEmptyPlaintext() {
        byte[] plaintext = new byte[0];
        String b64 = cryptoUtil.encryptB64(plaintext);
        byte[] decrypted = cryptoUtil.decryptB64(b64);

        Assertions.assertArrayEquals(plaintext, decrypted);
    }

    @Test
    void decrypt_shouldFailOnTamperedCiphertext() {
        byte[] plaintext = "secret".getBytes(StandardCharsets.UTF_8);
        String b64 = cryptoUtil.encryptB64(plaintext);
        // flip a character in the middle of the base64 string
        char[] chars = b64.toCharArray();
        int mid = chars.length / 2;
        chars[mid] = (chars[mid] == 'A') ? 'B' : 'A';
        String tampered = new String(chars);

        Assertions.assertThrows(IllegalStateException.class, () -> cryptoUtil.decryptB64(tampered));
    }

    @Test
    void rsaAvailable_shouldBeFalseWithPlaceholderKeys() {
        Assertions.assertFalse(cryptoUtil.rsaAvailable());
    }

    @Test
    void randomAesKey_shouldBe32Bytes() {
        byte[] key = cryptoUtil.randomAesKey();
        Assertions.assertEquals(32, key.length);
    }

    @Test
    void constructor_shouldRejectInvalidAesKeyLength() {
        GatewayProps.Security badSecurity = new GatewayProps.Security(
                "0123456789abcdef", // 8 bytes (invalid)
                "", "", "s", 300, 600, List.of(),
                new GatewayProps.Security.RateLimit(true, 60, 120), true
        );
        Assertions.assertThrows(IllegalStateException.class,
                () -> new CryptoUtil(new GatewayProps(null, badSecurity, null)));
    }
}
