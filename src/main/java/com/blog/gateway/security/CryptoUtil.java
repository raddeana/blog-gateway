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

    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final String RSA = "RSA/ECB/PKCS1Padding";
    private static final int IV_LEN = 12;     // 96-bit GCM IV
    private static final int TAG_LEN_BITS = 128;

    private final byte[] masterAesKey;        // 32 bytes
    private final PrivateKey rsaPrivate;       // nullable
    private final PublicKey rsaPublic;        // nullable
    private final SecureRandom random = new SecureRandom();

    public CryptoUtil(GatewayProps props) {
        this.masterAesKey = hexToBytes(props.security().aesKey());
        if (this.masterAesKey.length != 16 && this.masterAesKey.length != 32) {
            throw new IllegalStateException("aes-key must be 16 or 32 bytes (got "
                    + masterAesKey.length + ")");
        }
        this.rsaPrivate = loadPrivate(props.security().rsaPrivateKey());
        this.rsaPublic = loadPublic(props.security().rsaPublicKey());
    }

    public boolean rsaAvailable() {
        return rsaPrivate != null && rsaPublic != null;
    }

    /** Encrypt plaintext with the master key; returns Base64(iv||cipher). */
    public String encryptB64(byte[] plaintext) {
        return encryptB64(masterAesKey, plaintext);
    }

    /** Decrypt Base64(iv||cipher) produced by {@link #encryptB64}. */
    public byte[] decryptB64(String b64) {
        return decryptB64(masterAesKey, b64);
    }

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

    /** Unwrap a per-request AES key (Base64 RSA ciphertext) using the RSA private key. */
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

    /** Wrap a random AES key with the RSA public key (server-side demo utility). */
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

    /** Generate a random 256-bit AES key (used to mint a per-request key). */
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
