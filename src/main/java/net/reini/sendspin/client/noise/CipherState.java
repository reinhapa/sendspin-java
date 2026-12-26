package net.reini.sendspin.client.noise;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.spec.AlgorithmParameterSpec;

/**
 * A Noise {@code CipherState}: an AEAD key plus a strictly increasing nonce, using either
 * ChaCha20-Poly1305 or AES-256-GCM, both available from the JDK's built-in security providers.
 */
final class CipherState {

    private final CipherSuite suite;
    private byte[] key;
    private long nonce;

    CipherState(CipherSuite suite) {
        this.suite = suite;
    }

    boolean hasKey() {
        return key != null;
    }

    void initializeKey(byte[] key) {
        this.key = key;
        this.nonce = 0;
    }

    byte[] encryptWithAd(byte[] ad, byte[] plaintext) {
        if (!hasKey()) {
            return plaintext;
        }
        try {
            Cipher cipher = Cipher.getInstance(transformation());
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, algorithmName()), paramSpec(buildNonce(nonce)));
            cipher.updateAAD(ad);
            byte[] result = cipher.doFinal(plaintext);
            nonce++;
            return result;
        } catch (GeneralSecurityException e) {
            throw new NoiseException("encryption failed", e);
        }
    }

    byte[] decryptWithAd(byte[] ad, byte[] ciphertext) {
        if (!hasKey()) {
            return ciphertext;
        }
        try {
            Cipher cipher = Cipher.getInstance(transformation());
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, algorithmName()), paramSpec(buildNonce(nonce)));
            cipher.updateAAD(ad);
            byte[] result = cipher.doFinal(ciphertext);
            nonce++;
            return result;
        } catch (AEADBadTagException e) {
            throw new NoiseException("AEAD authentication failed (bad tag)", e);
        } catch (GeneralSecurityException e) {
            throw new NoiseException("decryption failed", e);
        }
    }

    private String transformation() {
        return suite == CipherSuite.CHACHA20_POLY1305 ? "ChaCha20-Poly1305" : "AES/GCM/NoPadding";
    }

    private String algorithmName() {
        return suite == CipherSuite.CHACHA20_POLY1305 ? "ChaCha20" : "AES";
    }

    private AlgorithmParameterSpec paramSpec(byte[] nonceBytes) {
        return suite == CipherSuite.CHACHA20_POLY1305
                ? new IvParameterSpec(nonceBytes)
                : new GCMParameterSpec(128, nonceBytes);
    }

    private byte[] buildNonce(long counter) {
        ByteBuffer buffer = ByteBuffer.allocate(12);
        if (suite == CipherSuite.CHACHA20_POLY1305) {
            // 4 zero bytes followed by a little-endian 64-bit counter.
            buffer.put(new byte[4]);
            buffer.order(ByteOrder.LITTLE_ENDIAN);
            buffer.putLong(counter);
        } else {
            // 4 zero bytes followed by a big-endian 64-bit counter.
            buffer.order(ByteOrder.BIG_ENDIAN);
            buffer.put(new byte[4]);
            buffer.putLong(counter);
        }
        return buffer.array();
    }
}
