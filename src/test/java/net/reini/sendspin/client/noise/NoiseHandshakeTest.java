package net.reini.sendspin.client.noise;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

/**
 * Verifies the responder (client) side of the KKpsk2 handshake against a hand-written initiator
 * (server) implementation built from the same low-level primitives, confirming both sides derive
 * identical transport keys and can exchange encrypted application data afterwards.
 */
class NoiseHandshakeTest {

    @Test
    void handshakeProducesMatchingTransportKeysUsingSentinelPsk() {
        CipherSuite suite = CipherSuite.CHACHA20_POLY1305;
        KeyPair serverStatic = X25519.generateKeyPair();
        KeyPair clientStatic = X25519.generateKeyPair();
        byte[] prologue = "client/init-bytes||server/init-bytes".getBytes(StandardCharsets.UTF_8);

        // --- Initiator (server) side, hand-rolled from the same primitives ---
        SymmetricState serverSym = new SymmetricState(suite.protocolName(), suite);
        serverSym.mixHash(prologue);
        serverSym.mixHash(X25519.encodePublicKey(serverStatic.getPublic()));
        serverSym.mixHash(X25519.encodePublicKey(clientStatic.getPublic()));

        KeyPair serverEphemeral = X25519.generateKeyPair();
        byte[] serverEphemeralPub = X25519.encodePublicKey(serverEphemeral.getPublic());
        serverSym.mixHash(serverEphemeralPub);
        serverSym.mixKey(serverEphemeralPub); // psk2: mix e.public into the chaining key too
        serverSym.mixKey(X25519.dh(serverEphemeral.getPrivate(), clientStatic.getPublic())); // es
        serverSym.mixKey(X25519.dh(serverStatic.getPrivate(), clientStatic.getPublic())); // ss
        String message1Payload = "{\"psk_id\":\"" + Psk.SENTINEL_ID + "\",\"psk_category\":\"sn\"}";
        byte[] message1Ciphertext = serverSym.encryptAndHash(message1Payload.getBytes(StandardCharsets.UTF_8));
        byte[] message1 = concat(serverEphemeralPub, message1Ciphertext);

        // --- Responder (client) side, the class under test ---
        ResponderHandshake responder =
                new ResponderHandshake(suite, prologue, clientStatic, serverStatic.getPublic());
        byte[] decodedPayload = responder.readMessage1(message1, (id, category) -> Psk.SENTINEL);
        assertEquals(message1Payload, new String(decodedPayload, StandardCharsets.UTF_8));

        byte[] appPayload = "{}".getBytes(StandardCharsets.UTF_8);
        byte[] message2 = responder.writeMessage2(appPayload);

        // --- Initiator finishes processing message 2 ---
        byte[] clientEphemeralPub = java.util.Arrays.copyOf(message2, X25519.KEY_LEN);
        byte[] message2Ciphertext = java.util.Arrays.copyOfRange(message2, X25519.KEY_LEN, message2.length);
        var clientEphemeralPublic = X25519.decodePublicKey(clientEphemeralPub);
        serverSym.mixHash(clientEphemeralPub);
        serverSym.mixKey(clientEphemeralPub); // psk2: mix e.public into the chaining key too
        serverSym.mixKey(X25519.dh(serverEphemeral.getPrivate(), clientEphemeralPublic)); // ee
        serverSym.mixKey(X25519.dh(serverStatic.getPrivate(), clientEphemeralPublic)); // se (initiator: DH(s, re))
        serverSym.mixKeyAndHash(Psk.SENTINEL);
        byte[] decryptedAppPayload = serverSym.decryptAndHash(message2Ciphertext);
        assertArrayEquals(appPayload, decryptedAppPayload);

        CipherState[] serverSplit = serverSym.split(suite);
        HandshakeResult serverResult = new HandshakeResult(serverSplit[0], serverSplit[1], serverSym.handshakeHash());
        HandshakeResult clientResult = responder.split();

        // Server sends with c1/receives with c2; client (responder) does the opposite -- verify round-trip.
        byte[] fromServer = serverResult.encrypt("hello-from-server".getBytes(StandardCharsets.UTF_8));
        assertArrayEquals("hello-from-server".getBytes(StandardCharsets.UTF_8), clientResult.decrypt(fromServer));

        byte[] fromClient = clientResult.encrypt("hello-from-client".getBytes(StandardCharsets.UTF_8));
        assertArrayEquals("hello-from-client".getBytes(StandardCharsets.UTF_8), serverResult.decrypt(fromClient));
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
}
