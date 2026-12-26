package net.reini.sendspin.client.pairing;

import java.io.ByteArrayOutputStream;
import java.util.Locale;

/**
 * Encodes/decodes a Sendspin <a href="#pairing-token">pairing token</a>: a {@code "SP:"} prefix,
 * a single version character, and a base32 (RFC 4648, no padding, {@code '2'}-&gt;{@code '9'}
 * transliterated) body.
 */
public final class PairingToken {

    /** Version {@code '0'}: a pairing PSK with the client identity ({@code client_key || pairing_psk}). */
    public static final char VERSION_PAIRING_PSK = '0';
    /** Version {@code '1'}: a per-session dynamic pairing code in the {@code 'qr_code'} emission format. */
    public static final char VERSION_DYNAMIC_QR_CODE = '1';

    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private PairingToken() {
    }

    public static String encode(char version, byte[] payload) {
        String body = base32Encode(payload).replace('2', '9');
        return "SP:" + version + body;
    }

    public static byte[] decode(char expectedVersion, String token) {
        String s = token.trim().toUpperCase(Locale.ROOT);
        if (s.startsWith("SP:")) {
            s = s.substring(3);
        }
        if (s.isEmpty()) {
            throw new IllegalArgumentException("empty pairing token");
        }
        char version = s.charAt(0);
        if (version != expectedVersion) {
            throw new IllegalArgumentException("unsupported pairing token version: " + version);
        }
        String body = s.substring(1).replace('9', '2');
        int padLen = (8 - body.length() % 8) % 8;
        StringBuilder padded = new StringBuilder(body);
        for (int i = 0; i < padLen; i++) {
            padded.append('=');
        }
        return base32Decode(padded.toString());
    }

    private static String base32Encode(byte[] data) {
        StringBuilder sb = new StringBuilder();
        int bits = 0;
        int value = 0;
        for (byte b : data) {
            value = (value << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                sb.append(ALPHABET.charAt((value >>> (bits - 5)) & 0x1F));
                bits -= 5;
            }
        }
        if (bits > 0) {
            sb.append(ALPHABET.charAt((value << (5 - bits)) & 0x1F));
        }
        return sb.toString();
    }

    private static byte[] base32Decode(String padded) {
        String s = padded.replace("=", "");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int bits = 0;
        int value = 0;
        for (char c : s.toCharArray()) {
            int idx = ALPHABET.indexOf(c);
            if (idx < 0) {
                throw new IllegalArgumentException("invalid base32 character: " + c);
            }
            value = (value << 5) | idx;
            bits += 5;
            if (bits >= 8) {
                out.write((value >>> (bits - 8)) & 0xFF);
                bits -= 8;
            }
        }
        return out.toByteArray();
    }
}
