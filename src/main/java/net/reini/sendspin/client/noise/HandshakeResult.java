package net.reini.sendspin.client.noise;

/** The outcome of a completed Noise KKpsk2 handshake: the two split transport cipher states. */
public final class HandshakeResult {

    private final CipherState sendCipher;
    private final CipherState receiveCipher;
    private final byte[] handshakeHash;

    HandshakeResult(CipherState sendCipher, CipherState receiveCipher, byte[] handshakeHash) {
        this.sendCipher = sendCipher;
        this.receiveCipher = receiveCipher;
        this.handshakeHash = handshakeHash;
    }

    public byte[] encrypt(byte[] plaintext) {
        return sendCipher.encryptWithAd(new byte[0], plaintext);
    }

    public byte[] decrypt(byte[] ciphertext) {
        return receiveCipher.decryptWithAd(new byte[0], ciphertext);
    }

    public byte[] handshakeHash() {
        return handshakeHash;
    }
}
