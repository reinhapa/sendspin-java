package net.reini.sendspin.client.pairing;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.security.SecureRandom;

import org.junit.jupiter.api.Test;

import net.reini.sendspin.client.noise.CipherSuite;

/**
 * Simulates both sides (server role {@code A}, client role {@code B}) of the static and dynamic
 * pairing code flows end to end at the protocol-logic level - CPace key exchange, key
 * confirmation, and {@code wrapped_psk}/{@code wrapped_nonce_B} sealing - using only the public
 * building blocks ({@link Cpace}, {@link PairingCode}, {@link PairingWrap}) a real server and this
 * client would each independently compute from the wire fields they exchange.
 */
class PairingFlowTest {

    private static final byte[] SERVER_AD = "server".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final byte[] CLIENT_AD = "client".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final byte[] H = randomBytes(32); // stand-in Noise handshake hash
    private static final int PAIRING_INDEX = 1;
    private static final int ROUND = 1;

    @Test
    void staticPairingCodeFlowAgreesOnPskAndConfirmationTags() {
        byte[] prs = "12345678".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] sid = sid(PAIRING_INDEX, ROUND);

        // Server (role A) and client (role B) each derive the same generator from PRS/CI/sid.
        byte[] generatorA = Cpace.calculateGenerator(prs, new byte[0], sid);
        byte[] generatorB = Cpace.calculateGenerator(prs, new byte[0], sid);
        assertArrayEquals(generatorA, generatorB);

        byte[] ya = Cpace.sampleScalar();
        byte[] yb = Cpace.sampleScalar();
        byte[] Ya = Cpace.scalarMultVfy(ya, generatorA);
        byte[] Yb = Cpace.scalarMultVfy(yb, generatorB);

        byte[] kServer = Cpace.scalarMultVfy(ya, Yb);
        byte[] kClient = Cpace.scalarMultVfy(yb, Ya);
        assertArrayEquals(kServer, kClient);

        byte[] iskServer = Cpace.isk(sid, kServer, Ya, SERVER_AD, Yb, CLIENT_AD);
        byte[] iskClient = Cpace.isk(sid, kClient, Ya, SERVER_AD, Yb, CLIENT_AD);
        assertArrayEquals(iskServer, iskClient);

        byte[] macKeyServer = Cpace.macKey(sid, iskServer);
        byte[] macKeyClient = Cpace.macKey(sid, iskClient);
        assertArrayEquals(macKeyServer, macKeyClient);

        // server_kc/client_kc: each side computes the other's tag the same way the sender did.
        byte[] serverKc = Cpace.confirmationTag(macKeyServer, Ya, SERVER_AD);
        assertArrayEquals(serverKc, Cpace.confirmationTag(macKeyClient, Ya, SERVER_AD));
        byte[] clientKc = Cpace.confirmationTag(macKeyClient, Yb, CLIENT_AD);
        assertArrayEquals(clientKc, Cpace.confirmationTag(macKeyServer, Yb, CLIENT_AD));

        // client/pair-finalize: wrapped_psk round-trips through the negotiated AEAD suite.
        for (CipherSuite suite : CipherSuite.values()) {
            byte[] newPsk = randomBytes(32);
            byte[] kWrapClient = PairingWrap.wrapKey(PairingWrap.PSK_LABEL, sid, iskClient);
            byte[] wrapped = PairingWrap.seal(suite, kWrapClient, newPsk);
            assertEquals(48, wrapped.length);
            byte[] kWrapServer = PairingWrap.wrapKey(PairingWrap.PSK_LABEL, sid, iskServer);
            assertArrayEquals(newPsk, PairingWrap.open(suite, kWrapServer, wrapped));
        }
    }

    @Test
    void dynamicPairingCodeFlowBindsCommitmentAndDerivesMatchingCode() {
        byte[] sid = sid(PAIRING_INDEX, ROUND);

        // Client commits to nonce_B before learning anything from the server.
        byte[] nonceB = Cpace.sampleScalar();
        byte[] commitB = PairingCode.commit(nonceB);

        // Server's first round nonce_A arrives; both sides derive the same 'digits' pairing code.
        byte[] nonceA = randomBytes(32);
        byte[] codeServerSide = PairingCode.digitsCode(H, nonceA, nonceB /* leaked only via operator entry */);
        byte[] codeClientSide = PairingCode.digitsCode(H, nonceA, nonceB);
        assertArrayEquals(codeServerSide, codeClientSide);
        assertEquals(6, codeClientSide.length);
        assertTrue(new String(codeClientSide, java.nio.charset.StandardCharsets.US_ASCII).matches("\\d{6}"));

        byte[] generator = Cpace.calculateGenerator(codeClientSide, new byte[0], sid);
        byte[] ya = Cpace.sampleScalar();
        byte[] yb = Cpace.sampleScalar();
        byte[] Ya = Cpace.scalarMultVfy(ya, generator);
        byte[] Yb = Cpace.scalarMultVfy(yb, generator);
        byte[] k = Cpace.scalarMultVfy(ya, Yb);
        assertArrayEquals(k, Cpace.scalarMultVfy(yb, Ya));

        byte[] isk = Cpace.isk(sid, k, Ya, SERVER_AD, Yb, CLIENT_AD);

        // Server verifies: wrapped_nonce_B unwraps to a nonce_B whose commitment matches commit_B,
        // and the entered code matches derived_code(h, nonce_A, nonce_B).
        byte[] kWrapNonce = PairingWrap.wrapKey(PairingWrap.NONCE_LABEL, sid, isk);
        byte[] wrappedNonceB = PairingWrap.seal(CipherSuite.CHACHA20_POLY1305, kWrapNonce, nonceB);
        byte[] recoveredNonceB = PairingWrap.open(CipherSuite.CHACHA20_POLY1305, kWrapNonce, wrappedNonceB);
        assertArrayEquals(nonceB, recoveredNonceB);
        assertArrayEquals(commitB, PairingCode.commit(recoveredNonceB));
        assertArrayEquals(codeClientSide, PairingCode.digitsCode(H, nonceA, recoveredNonceB));
    }

    private static byte[] sid(int pairingIndex, int round) {
        byte[] prefix = "sendspin-pair-pake-v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        ByteBuffer buffer = ByteBuffer.allocate(prefix.length + H.length + 8);
        buffer.put(prefix).put(H).putInt(pairingIndex).putInt(round);
        return buffer.array();
    }

    private static byte[] randomBytes(int length) {
        byte[] data = new byte[length];
        new SecureRandom().nextBytes(data);
        return data;
    }
}
