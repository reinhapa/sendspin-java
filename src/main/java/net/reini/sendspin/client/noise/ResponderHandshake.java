package net.reini.sendspin.client.noise;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;

/**
 * Implements the responder side (always the Sendspin client) of the Noise {@code KKpsk2} handshake
 * pattern:
 * <pre>
 *   -&gt; s
 *   &lt;- s
 *   ...
 *   -&gt; e, es, ss
 *   &lt;- e, ee, se, psk
 * </pre>
 * Both static keys (client_id / server_id) must already be known from the cleartext
 * {@code client/init} / {@code server/init} exchange before this handshake runs.
 */
public final class ResponderHandshake {

    public interface PskLookup {
        /** Returns the pre-shared key for the given {@code psk_id}/{@code psk_category}, or {@code null}. */
        byte[] find(String pskId, String pskCategory);
    }

    private final CipherSuite suite;
    private final SymmetricState symmetricState;
    private final PublicKey remoteStaticPublic;
    private final PrivateKey localStaticPrivateForDh;
    private KeyPair localEphemeral;
    private PublicKey remoteEphemeral;
    private String pskId;
    private String pskCategory;
    private byte[] matchedPsk;

    public ResponderHandshake(CipherSuite suite, byte[] prologue, KeyPair localStaticKeyPair,
            PublicKey remoteStaticPublic) {
        this.suite = suite;
        this.symmetricState = new SymmetricState(suite.protocolName(), suite);
        this.localStaticPrivateForDh = localStaticKeyPair.getPrivate();
        this.remoteStaticPublic = remoteStaticPublic;
        symmetricState.mixHash(prologue);
        // Pre-messages: "-> s" (initiator/server static) then "<- s" (responder/client static).
        symmetricState.mixHash(X25519.encodePublicKey(remoteStaticPublic));
        symmetricState.mixHash(X25519.encodePublicKey(localStaticKeyPair.getPublic()));
    }

    /** Processes Noise message 1 (server -&gt; client: e, es, ss) and returns the decrypted payload. */
    public byte[] readMessage1(byte[] message, PskLookup pskLookup) {
        if (message.length < X25519.KEY_LEN) {
            throw new NoiseException("Noise message 1 too short");
        }
        byte[] ePub = Arrays.copyOf(message, X25519.KEY_LEN);
        byte[] ciphertext = Arrays.copyOfRange(message, X25519.KEY_LEN, message.length);
        remoteEphemeral = X25519.decodePublicKey(ePub);
        symmetricState.mixHash(ePub);
        // psk2: the PSK modifier requires mixing the ephemeral public key into the chaining key too.
        symmetricState.mixKey(ePub);
        // es: responder computes DH(s, re)
        symmetricState.mixKey(X25519.dh(localStaticPrivateForDh, remoteEphemeral));
        // ss: DH(s, rs)
        symmetricState.mixKey(X25519.dh(localStaticPrivateForDh, remoteStaticPublic));
        byte[] payload = symmetricState.decryptAndHash(ciphertext);
        var json = net.reini.sendspin.client.json.Json.parseObject(new String(payload, StandardCharsets.UTF_8));
        pskId = String.valueOf(json.get("psk_id"));
        pskCategory = String.valueOf(json.get("psk_category"));
        byte[] psk = pskLookup.find(pskId, pskCategory);
        if (psk == null) {
            throw new NoiseException("no matching PSK for psk_id=" + pskId + " category=" + pskCategory);
        }
        this.matchedPsk = psk;
        return payload;
    }

    public String pskId() {
        return pskId;
    }

    public String pskCategory() {
        return pskCategory;
    }

    /** Builds Noise message 2 (client -&gt; server: e, ee, se, psk) carrying the given payload. */
    public byte[] writeMessage2(byte[] payload) {
        if (matchedPsk == null) {
            throw new NoiseException("message 1 must be processed before message 2 is written");
        }
        localEphemeral = X25519.generateKeyPair();
        byte[] ePub = X25519.encodePublicKey(localEphemeral.getPublic());
        symmetricState.mixHash(ePub);
        // psk2: the PSK modifier requires mixing the ephemeral public key into the chaining key too.
        symmetricState.mixKey(ePub);
        // ee
        symmetricState.mixKey(X25519.dh(localEphemeral.getPrivate(), remoteEphemeral));
        // se: responder computes DH(e, rs)... wait: se token for responder = DH(e, rs)
        symmetricState.mixKey(X25519.dh(localEphemeral.getPrivate(), remoteStaticPublic));
        symmetricState.mixKeyAndHash(matchedPsk);
        byte[] ciphertext = symmetricState.encryptAndHash(payload);
        byte[] result = new byte[ePub.length + ciphertext.length];
        System.arraycopy(ePub, 0, result, 0, ePub.length);
        System.arraycopy(ciphertext, 0, result, ePub.length, ciphertext.length);
        return result;
    }

    /** Completes the handshake, returning the split transport cipher states (responder view). */
    public HandshakeResult split() {
        CipherState[] states = symmetricState.split(suite);
        // Responder: c2 for sending, c1 for receiving (initiator uses the opposite).
        return new HandshakeResult(states[1], states[0], symmetricState.handshakeHash());
    }
}
