package net.reini.sendspin.client.noise;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import javax.crypto.KeyAgreement;
import java.math.BigInteger;
import java.security.interfaces.XECPublicKey;

/** Curve25519 (X25519) key generation and Diffie-Hellman, using the JDK's built-in {@code XDH} support. */
public final class X25519 {

    private static final NamedParameterSpec SPEC = new NamedParameterSpec("X25519");
    public static final int KEY_LEN = 32;

    private X25519() {
    }

    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("XDH");
            generator.initialize(SPEC);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new NoiseException("failed to generate X25519 key pair", e);
        }
    }

    /** Encodes a public key as its raw 32-byte little-endian u-coordinate. */
    public static byte[] encodePublicKey(PublicKey publicKey) {
        XECPublicKey xecKey = (XECPublicKey) publicKey;
        byte[] u = xecKey.getU().toByteArray();
        // BigInteger is big-endian and may include a leading sign byte; convert to little-endian, 32 bytes.
        byte[] result = new byte[KEY_LEN];
        for (int i = 0; i < Math.min(u.length, KEY_LEN); i++) {
            result[i] = u[u.length - 1 - i];
        }
        return result;
    }

    public static PublicKey decodePublicKey(byte[] raw) {
        if (raw.length != KEY_LEN) {
            throw new NoiseException("invalid X25519 public key length: " + raw.length);
        }
        byte[] be = new byte[KEY_LEN];
        for (int i = 0; i < KEY_LEN; i++) {
            be[i] = raw[KEY_LEN - 1 - i];
        }
        BigInteger u = new BigInteger(1, be);
        try {
            KeyFactory kf = KeyFactory.getInstance("XDH");
            return kf.generatePublic(new XECPublicKeySpec(SPEC, u));
        } catch (GeneralSecurityException e) {
            throw new NoiseException("failed to decode X25519 public key", e);
        }
    }

    public static PrivateKey decodePrivateKey(byte[] raw) {
        try {
            KeyFactory kf = KeyFactory.getInstance("XDH");
            return kf.generatePrivate(new XECPrivateKeySpec(SPEC, raw));
        } catch (GeneralSecurityException e) {
            throw new NoiseException("failed to decode X25519 private key", e);
        }
    }

    public static byte[] dh(PrivateKey privateKey, PublicKey publicKey) {
        try {
            KeyAgreement agreement = KeyAgreement.getInstance("XDH");
            agreement.init(privateKey);
            agreement.doPhase(publicKey, true);
            return agreement.generateSecret();
        } catch (GeneralSecurityException e) {
            throw new NoiseException("X25519 key agreement failed", e);
        }
    }
}
