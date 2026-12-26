package net.reini.sendspin.client.pairing;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class PairingTokenTest {

    @Test
    void encodesTheSpecReferenceVector() {
        byte[] clientKey = new byte[32];
        byte[] pairingPsk = new byte[32];
        for (int i = 0; i < 32; i++) {
            clientKey[i] = (byte) i;
            pairingPsk[i] = (byte) (0xe0 + i);
        }
        byte[] payload = new byte[64];
        System.arraycopy(clientKey, 0, payload, 0, 32);
        System.arraycopy(pairingPsk, 0, payload, 32, 32);

        String token = PairingToken.encode(PairingToken.VERSION_PAIRING_PSK, payload);

        assertEquals("SP:0AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYP6BYPC4PSOLZXH5DU6V97M5XXO74HR6LZ7J5PW674PT6X37T6757Y",
                token);
    }

    @Test
    void decodeReversesEncode() {
        byte[] payload = new byte[64];
        for (int i = 0; i < payload.length; i++) {
            payload[i] = (byte) (i * 7 + 3);
        }
        String token = PairingToken.encode(PairingToken.VERSION_PAIRING_PSK, payload);

        byte[] decoded = PairingToken.decode(PairingToken.VERSION_PAIRING_PSK, token);

        assertArrayEquals(payload, decoded);
    }

    @Test
    void decodeIsLenientWithCaseAndWhitespace() {
        byte[] payload = new byte[64];
        String token = PairingToken.encode(PairingToken.VERSION_PAIRING_PSK, payload);

        byte[] decoded = PairingToken.decode(PairingToken.VERSION_PAIRING_PSK, "  " + token.toLowerCase() + "  ");

        assertArrayEquals(payload, decoded);
    }
}
