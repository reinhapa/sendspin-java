package net.reini.sendspin.client.pairing;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

import net.reini.sendspin.client.noise.NoiseException;

/**
 * The dynamic pairing code flow's commit-and-reveal binding values and pairing-code derivation, and
 * the static pairing code's fixed-value encoding - both as defined by the pairing spec.
 */
public final class PairingCode {

    private static final String COMMIT_LABEL = "sendspin-pair-commit-v1";
    private static final String DERIVE_LABEL = "sendspin-pairing-code-derive-v1";
    private static final BigInteger TEN_POW_6 = BigInteger.valueOf(1_000_000L);

    private PairingCode() {
    }

    /** {@code commit_B = SHA-256("sendspin-pair-commit-v1" || nonce_B)}. */
    public static byte[] commit(byte[] nonceB) {
        return sha256(concat(COMMIT_LABEL.getBytes(StandardCharsets.US_ASCII), nonceB));
    }

    /**
     * {@code digest = SHA-256("sendspin-pairing-code-derive-v1" || h || nonce_A || nonce_B)}, the
     * common basis for both emission formats.
     */
    public static byte[] digest(byte[] h, byte[] nonceA, byte[] nonceB) {
        return sha256(concat(DERIVE_LABEL.getBytes(StandardCharsets.US_ASCII), concat(h, concat(nonceA, nonceB))));
    }

    /** The {@code 'digits'} emission format: the digest reduced to 6 zero-padded decimal digits, as UTF-8 bytes. */
    public static byte[] digitsCode(byte[] h, byte[] nonceA, byte[] nonceB) {
        BigInteger value = new BigInteger(1, digest(h, nonceA, nonceB)).mod(TEN_POW_6);
        String digits = String.format("%06d", value);
        return digits.getBytes(StandardCharsets.US_ASCII);
    }

    /** The {@code 'qr_code'} emission format: the first 24 raw bytes of the digest. */
    public static byte[] qrCode(byte[] h, byte[] nonceA, byte[] nonceB) {
        return Arrays.copyOf(digest(h, nonceA, nonceB), 24);
    }

    /** Encodes a fixed 8-digit static pairing code as the UTF-8 decimal digits used as CPace {@code PRS}. */
    public static byte[] staticCodePrs(String eightDigitCode) {
        return eightDigitCode.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new NoiseException("SHA-256 failed", e);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }
}
