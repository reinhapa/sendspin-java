package net.reini.sendspin.client.noise;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HexFormat;

/** The well-known Sentinel pre-shared key used by clients with no pairing record yet. */
public final class Psk {

    public static final byte[] SENTINEL = sha256("sendspin-sentinel-psk-v1".getBytes(StandardCharsets.UTF_8));
    public static final String SENTINEL_ID = pskId(SENTINEL);

    private Psk() {
    }

    /** {@code psk_id = base64url(SHA-256("sendspin-psk-id-v1" || PSK))}, 43 characters. */
    public static String pskId(byte[] psk) {
        byte[] prefix = "sendspin-psk-id-v1".getBytes(StandardCharsets.UTF_8);
        byte[] input = new byte[prefix.length + psk.length];
        System.arraycopy(prefix, 0, input, 0, prefix.length);
        System.arraycopy(psk, 0, input, prefix.length, psk.length);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(sha256(input));
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new NoiseException("SHA-256 not available", e);
        }
    }

    public static String hex(byte[] data) {
        return HexFormat.of().formatHex(data);
    }
}
