package com.blog.gateway.security;

import com.blog.gateway.config.GatewayProps;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Crypto helper for body encryption / decryption.
 *
 * <p>Primary path: AES-256-GCM with a pre-shared master key from configuration.
 * Wire format = Base64( IV(12B) || ciphertext+tag ).
 *
 * <p>Optional path: per-request AES key wrapped with RSA (X-Data-Key header). RSA keys
 * are loaded from config if valid; otherwise the master-key path is used exclusively.
 */
@Component
public class CryptoUtil {

    private static final Logger log = LoggerFactory.getLogger(CryptoUtil.class);

    /** AES-GCM cipher transformation (GCM = authenticated encryption). */
    private static final String AES_GCM = "AES/GCM/NoPadding";

    /** RSA cipher transformation used to wrap/unwrap per-request AES keys. */
    private static final String RSA = "RSA/ECB/PKCS1Padding";

    /** GCM IV length in bytes (96-bit nonce, the recommended size). */
    private static final int IV_LEN = 12;

    /** GCM authentication tag length in bits. */
    private static final int TAG_LEN_BITS = 128;

    /** Pre-shared AES master key (16 or 32 bytes) from {@code gateway.security.aes-key}. */
    private final byte[] masterAesKey;

    /** RSA private key (PKCS#8) for unwrapping data keys; {@code null} when not configured. */
    private final PrivateKey rsaPrivate;

    /** RSA public key (X.509) for wrapping data keys; {@code null} when not configured. */
    private final PublicKey rsaPublic;

    /** Cryptographically strong RNG for IVs and generated keys. */
    private final SecureRandom random = new SecureRandom();

    /**
     * Load the AES master key and optional RSA keypair from configuration.
     *
     * @param props bound {@code gateway.*} properties; {@code aes-key} must be hex
     *              decoding to 16 or 32 bytes
     * @throws IllegalStateException if the AES key length is invalid
     */
    public CryptoUtil(GatewayProps props) {
        this.masterAesKey = hexToBytes(props.security().aesKey());
        if (this.masterAesKey.length != 16 && this.masterAesKey.length != 32) {
            throw new IllegalStateException("aes-key must be 16 or 32 bytes (got "
                    + masterAesKey.length + ")");
        }
        this.rsaPrivate = loadPrivate(props.security().rsaPrivateKey());
        this.rsaPublic = loadPublic(props.security().rsaPublicKey());
    }

    /**
     * @return {@code true} if both an RSA private and public key were successfully loaded
     */
    public boolean rsaAvailable() {
        return rsaPrivate != null && rsaPublic != null;
    }

    /**
     * Encrypt plaintext with the master AES key.
     *
     * @param plaintext raw bytes to encrypt
     * @return Base64-encoded {@code IV(12B) || ciphertext+tag}
     */
    public String encryptB64(byte[] plaintext) {
        return encryptB64(masterAesKey, plaintext);
    }

    /**
     * Decrypt a master-key-encrypted payload.
     *
     * @param b64 Base64 of {@code IV(12B) || ciphertext+tag}
     * @return the decrypted plaintext bytes
     * @throws IllegalStateException if decryption fails (bad key, tampered tag, etc.)
     */
    public byte[] decryptB64(String b64) {
        return decryptB64(masterAesKey, b64);
    }

    /**
     * Encrypt plaintext with an explicit AES key (master key or a per-request key).
     *
     * @param aesKey    16- or 32-byte AES key
     * @param plaintext raw bytes to encrypt
     * @return Base64-encoded {@code IV(12B) || ciphertext+tag}
     * @throws IllegalStateException if encryption fails
     */
    public String encryptB64(byte[] aesKey, byte[] plaintext) {
        try {
            byte[] iv = new byte[IV_LEN];
            random.nextBytes(iv);
            Cipher c = Cipher.getInstance(AES_GCM);
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(TAG_LEN_BITS, iv));
            byte[] cipher = c.doFinal(plaintext);
            byte[] out = new byte[iv.length + cipher.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(cipher, 0, out, iv.length, cipher.length);
            return Base64.getEncoder().encodeToString(out);
        } catch (Exception e) {
            throw new IllegalStateException("AES-GCM encrypt failed", e);
        }
    }

    /**
     * Decrypt a payload using an explicit AES key.
     *
     * @param aesKey 16- or 32-byte AES key matching the one used to encrypt
     * @param b64    Base64 of {@code IV(12B) || ciphertext+tag}
     * @return the decrypted plaintext bytes
     * @throws IllegalStateException if decryption fails
     */
    public byte[] decryptB64(byte[] aesKey, String b64) {
        try {
            byte[] data = Base64.getDecoder().decode(b64);
            byte[] iv = new byte[IV_LEN];
            System.arraycopy(data, 0, iv, 0, IV_LEN);
            byte[] cipher = new byte[data.length - IV_LEN];
            System.arraycopy(data, IV_LEN, cipher, 0, cipher.length);
            Cipher c = Cipher.getInstance(AES_GCM);
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(TAG_LEN_BITS, iv));
            return c.doFinal(cipher);
        } catch (Exception e) {
            throw new IllegalStateException("AES-GCM decrypt failed", e);
        }
    }

    /**
     * Unwrap a per-request AES key that was encrypted with the RSA public key.
     *
     * @param rsaCipherB64 Base64 RSA ciphertext of the AES key (from {@code X-Data-Key})
     * @return the raw AES key bytes
     * @throws IllegalStateException if RSA is not configured or unwrapping fails
     */
    public byte[] unwrapDataKey(String rsaCipherB64) {
        if (rsaPrivate == null) {
            throw new IllegalStateException("RSA private key not configured");
        }
        try {
            Cipher c = Cipher.getInstance(RSA);
            c.init(Cipher.UNWRAP_MODE, rsaPrivate);
            return c.doFinal(Base64.getDecoder().decode(rsaCipherB64));
        } catch (Exception e) {
            throw new IllegalStateException("RSA unwrap failed", e);
        }
    }

    /**
     * Wrap an AES key with the RSA public key (server-side demo / key-minting utility).
     *
     * @param aesKey raw AES key bytes
     * @return Base64 RSA ciphertext of the key
     * @throws IllegalStateException if RSA is not configured or wrapping fails
     */
    public String wrapDataKey(byte[] aesKey) {
        if (rsaPublic == null) {
            throw new IllegalStateException("RSA public key not configured");
        }
        try {
            Cipher c = Cipher.getInstance(RSA);
            c.init(Cipher.ENCRYPT_MODE, rsaPublic);
            return Base64.getEncoder().encodeToString(c.doFinal(aesKey));
        } catch (Exception e) {
            throw new IllegalStateException("RSA wrap failed", e);
        }
    }

    /**
     * Generate a random 256-bit AES key for per-request encryption.
     *
     * @return the raw 32-byte AES key
     * @throws IllegalStateException if key generation fails
     */
    public byte[] randomAesKey() {
        try {
            KeyGenerator g = KeyGenerator.getInstance("AES");
            g.init(256, random);
            SecretKey k = g.generateKey();
            return k.getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException("AES key gen failed", e);
        }
    }

    // ---- key loading ----

    /**
     * Load an RSA private key from a Base64 DER (PKCS#8) string.
     *
     * @param b64 Base64 DER, or {@code null}/blank/placeholder
     * @return the private key, or {@code null} if absent/invalid (RSA then disabled)
     */
    private PrivateKey loadPrivate(String b64) {
        if (b64 == null || b64.isBlank()) {
            return null;
        }
        try {
            byte[] der = Base64.getDecoder().decode(b64.replaceAll("\\s+", ""));
            return KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (Exception e) {
            log.warn("RSA private key not loaded (likely placeholder): {}", e.getMessage());
            return null;
        }
    }

    /**
     * Load an RSA public key from a Base64 DER (X.509) string.
     *
     * @param b64 Base64 DER, or {@code null}/blank/placeholder
     * @return the public key, or {@code null} if absent/invalid
     */
    private PublicKey loadPublic(String b64) {
        if (b64 == null || b64.isBlank()) {
            return null;
        }
        try {
            byte[] der = Base64.getDecoder().decode(b64.replaceAll("\\s+", ""));
            return KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(der));
        } catch (Exception e) {
            log.warn("RSA public key not loaded (likely placeholder): {}", e.getMessage());
            return null;
        }
    }

    /**
     * Decode a hexadecimal string to bytes.
     *
     * @param hex even-length hex string (e.g. the {@code aes-key} config value)
     * @return the decoded byte array
     */
    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) ((Character.digit(hex.charAt(i * 2), 16) << 4)
                    | Character.digit(hex.charAt(i * 2 + 1), 16));
        }
        return out;
    }
}
