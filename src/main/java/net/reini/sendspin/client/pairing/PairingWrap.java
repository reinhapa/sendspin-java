package net.reini.sendspin.client.pairing;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.spec.AlgorithmParameterSpec;

import net.reini.sendspin.client.noise.CipherSuite;
import net.reini.sendspin.client.noise.NoiseException;

/**
 * Implements the pairing spec's <a href="#wrapping">wrapping</a> scheme: sealing a 32-byte value
 * (the new long-term PSK, or the dynamic pairing code flow's commitment-opening nonce) under a key
 * derived from the CPace output, using the connection's negotiated AEAD cipher suite with a
 * 12-byte all-zero nonce and empty associated data.
 */
public final class PairingWrap {

    public static final String PSK_LABEL = "sendspin-pair-psk-wrap-v1";
    public static final String NONCE_LABEL = "sendspin-pair-nonce-wrap-v1";

    private static final byte[] ZERO_NONCE = new byte[12];

    private PairingWrap() {
    }

    /** {@code K_wrap = SHA-256(label || sid || ISK)}. */
    public static byte[] wrapKey(String label, byte[] sid, byte[] isk) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            digest.update(label.getBytes(StandardCharsets.US_ASCII));
            digest.update(sid);
            digest.update(isk);
            return digest.digest();
        } catch (GeneralSecurityException e) {
            throw new NoiseException("SHA-256 failed", e);
        }
    }

    /** Seals a 32-byte value, producing the 48-byte ciphertext-plus-tag carried on the wire. */
    public static byte[] seal(CipherSuite suite, byte[] kWrap, byte[] value) {
        try {
            Cipher cipher = Cipher.getInstance(transformation(suite));
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kWrap, algorithmName(suite)), paramSpec(suite));
            return cipher.doFinal(value);
        } catch (GeneralSecurityException e) {
            throw new NoiseException("pairing wrap failed", e);
        }
    }

    /** Unwraps a 48-byte sealed value, recovering the 32-byte plaintext. */
    public static byte[] open(CipherSuite suite, byte[] kWrap, byte[] sealed) {
        try {
            Cipher cipher = Cipher.getInstance(transformation(suite));
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kWrap, algorithmName(suite)), paramSpec(suite));
            return cipher.doFinal(sealed);
        } catch (AEADBadTagException e) {
            throw new NoiseException("pairing unwrap failed (bad tag)", e);
        } catch (GeneralSecurityException e) {
            throw new NoiseException("pairing unwrap failed", e);
        }
    }

    private static String transformation(CipherSuite suite) {
        return suite == CipherSuite.CHACHA20_POLY1305 ? "ChaCha20-Poly1305" : "AES/GCM/NoPadding";
    }

    private static String algorithmName(CipherSuite suite) {
        return suite == CipherSuite.CHACHA20_POLY1305 ? "ChaCha20" : "AES";
    }

    private static AlgorithmParameterSpec paramSpec(CipherSuite suite) {
        return suite == CipherSuite.CHACHA20_POLY1305
                ? new IvParameterSpec(ZERO_NONCE)
                : new GCMParameterSpec(128, ZERO_NONCE);
    }
}
