package net.reini.sendspin.client.noise;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/** The Noise {@code SymmetricState}: chaining key, handshake hash and the current cipher state. */
final class SymmetricState {

    private static final int HASH_LEN = 32;

    private byte[] chainingKey;
    private byte[] handshakeHash;
    private final CipherState cipherState;

    SymmetricState(String protocolName, CipherSuite suite) {
        byte[] nameBytes = protocolName.getBytes(StandardCharsets.UTF_8);
        if (nameBytes.length <= HASH_LEN) {
            handshakeHash = Arrays.copyOf(nameBytes, HASH_LEN);
        } else {
            handshakeHash = sha256(nameBytes);
        }
        chainingKey = handshakeHash.clone();
        cipherState = new CipherState(suite);
    }

    byte[] handshakeHash() {
        return handshakeHash;
    }

    void mixHash(byte[] data) {
        handshakeHash = sha256(concat(handshakeHash, data));
    }

    void mixKey(byte[] inputKeyMaterial) {
        byte[][] out = Hkdf.hkdf(chainingKey, inputKeyMaterial, 2);
        chainingKey = out[0];
        cipherState.initializeKey(Arrays.copyOf(out[1], HASH_LEN));
    }

    void mixKeyAndHash(byte[] inputKeyMaterial) {
        byte[][] out = Hkdf.hkdf(chainingKey, inputKeyMaterial, 3);
        chainingKey = out[0];
        mixHash(out[1]);
        cipherState.initializeKey(Arrays.copyOf(out[2], HASH_LEN));
    }

    byte[] encryptAndHash(byte[] plaintext) {
        byte[] ciphertext = cipherState.encryptWithAd(handshakeHash, plaintext);
        mixHash(ciphertext);
        return ciphertext;
    }

    byte[] decryptAndHash(byte[] ciphertext) {
        byte[] plaintext = cipherState.decryptWithAd(handshakeHash, ciphertext);
        mixHash(ciphertext);
        return plaintext;
    }

    /** Returns the two transport cipher states derived from the final chaining key. */
    CipherState[] split(CipherSuite suite) {
        byte[][] out = Hkdf.hkdf(chainingKey, new byte[0], 2);
        CipherState c1 = new CipherState(suite);
        c1.initializeKey(Arrays.copyOf(out[0], HASH_LEN));
        CipherState c2 = new CipherState(suite);
        c2.initializeKey(Arrays.copyOf(out[1], HASH_LEN));
        return new CipherState[]{c1, c2};
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new NoiseException("SHA-256 not available", e);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
}
