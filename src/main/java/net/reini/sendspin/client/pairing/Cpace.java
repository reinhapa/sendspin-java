package net.reini.sendspin.client.pairing;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import net.reini.sendspin.client.noise.NoiseException;
import net.reini.sendspin.client.noise.X25519;

/**
 * A from-scratch, pure-Java implementation of CPACE-X25519-SHA512 (draft-irtf-cfrg-cpace-21), the
 * PAKE construction the Sendspin spec's code-based pairing flows (static/dynamic pairing code)
 * build on. The server takes CPace role {@code A} (initiator), the client role {@code B}
 * (responder).
 *
 * <p>Field arithmetic for the Elligator2 map-to-curve step (used by {@code calculate_generator})
 * is implemented directly over {@code GF(2^255 - 19)} with {@link BigInteger}; the group's scalar
 * multiplication itself is delegated to the JDK's built-in {@code XDH}/X25519 support via
 * {@link X25519}.
 */
public final class Cpace {

    /** {@code p = 2^255 - 19}, the Curve25519 field order. */
    private static final BigInteger P =
            BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger CURVE_A = BigInteger.valueOf(486662);
    /** The non-square Elligator2 constant for Curve25519 (per the CPace appendix). */
    private static final BigInteger Z = BigInteger.TWO;
    private static final BigInteger LEGENDRE_POWER =
            P.subtract(BigInteger.ONE).divide(BigInteger.TWO);
    private static final BigInteger TWO_INV = BigInteger.TWO.modInverse(P);

    private static final byte[] DSI = "CPace255".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final byte[] DSI_ISK =
            "CPace255_ISK".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final int HASH_INPUT_BLOCK_SIZE = 128; // SHA-512 block size, in bytes.
    private static final int FIELD_SIZE_BYTES = 32;
    private static final int FIELD_SIZE_BITS = 255;

    private Cpace() {
    }

    /** Draws a fresh 32-byte CPace scalar from a CSPRNG. */
    public static byte[] sampleScalar() {
        byte[] scalar = new byte[FIELD_SIZE_BYTES];
        new SecureRandom().nextBytes(scalar);
        return scalar;
    }

    /**
     * {@code G.calculate_generator(H, PRS, CI, sid)}: deterministically derives the CPace group
     * generator from the password-related string, the channel identifier and the session id.
     */
    public static byte[] calculateGenerator(byte[] prs, byte[] ci, byte[] sid) {
        byte[] genStr = generatorString(prs, ci, sid);
        byte[] hash = sha512(genStr);
        byte[] truncated = new byte[FIELD_SIZE_BYTES];
        System.arraycopy(hash, 0, truncated, 0, FIELD_SIZE_BYTES);
        BigInteger u = decodeUCoordinate(truncated);
        BigInteger x = elligator2(u);
        return encodeUCoordinate(x);
    }

    private static byte[] generatorString(byte[] prs, byte[] ci, byte[] sid) {
        int lenZpad = Math.max(0, HASH_INPUT_BLOCK_SIZE - 1 - prependLen(prs).length - prependLen(DSI).length);
        return lvCat(DSI, prs, new byte[lenZpad], ci, sid);
    }

    private static BigInteger elligator2(BigInteger r) {
        // v = -A / (1 + z*r^2)
        BigInteger denom = BigInteger.ONE.add(Z.multiply(r).multiply(r)).mod(P);
        BigInteger v = CURVE_A.negate().multiply(denom.modInverse(P)).mod(P);
        // epsilon = legendre(v^3 + A*v^2 + B*v) via exponentiation to (p-1)/2; B = 1.
        BigInteger poly = v.multiply(v).multiply(v)
                .add(CURVE_A.multiply(v).multiply(v))
                .add(v)
                .mod(P);
        BigInteger epsilon = poly.modPow(LEGENDRE_POWER, P);
        BigInteger oneMinusEpsilon = BigInteger.ONE.subtract(epsilon).mod(P);
        BigInteger x = epsilon.multiply(v).subtract(oneMinusEpsilon.multiply(CURVE_A).multiply(TWO_INV)).mod(P);
        return x;
    }

    /** {@code decodeUCoordinate}: little-endian decode, masking the unused top bit for 255 bits. */
    private static BigInteger decodeUCoordinate(byte[] u) {
        byte[] masked = u.clone();
        masked[FIELD_SIZE_BYTES - 1] &= (byte) ((1 << (FIELD_SIZE_BITS % 8)) - 1);
        return littleEndianToBigInteger(masked);
    }

    private static byte[] encodeUCoordinate(BigInteger x) {
        return bigIntegerToLittleEndian(x.mod(P), FIELD_SIZE_BYTES);
    }

    /**
     * {@code G.scalar_mult_vfy(y, point)}: the X25519 ladder, returning {@code null} (CPace's
     * {@code G.I}) when the point is a low-order point whose result the caller MUST abort on.
     */
    public static byte[] scalarMultVfy(byte[] scalar, byte[] point) {
        try {
            byte[] result = X25519.dh(X25519.decodePrivateKey(scalar), X25519.decodePublicKey(point));
            return isAllZero(result) ? null : result;
        } catch (RuntimeException e) {
            // The JDK's XDH implementation rejects some low-order/weak points outright; either
            // way, per the spec this is an abort condition, not a protocol error to propagate.
            return null;
        }
    }

    private static boolean isAllZero(byte[] data) {
        for (byte b : data) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * {@code ISK = H.hash(lv_cat(G.DSI || "_ISK", sid, K) || transcript_ir(Ya,ADa,Yb,ADb))}, using
     * the initiator-responder transcript ({@code transcript_ir}), matching Sendspin's fixed
     * server-then-client message ordering.
     */
    public static byte[] isk(byte[] sid, byte[] k, byte[] ya, byte[] ada, byte[] yb, byte[] adb) {
        byte[] transcript = concat(lvCat(ya, ada), lvCat(yb, adb));
        return sha512(concat(lvCat(DSI_ISK, sid, k), transcript));
    }

    /** {@code mac_key = H.hash("CPaceMac" || sid || ISK)}, per the spec's key-confirmation recipe. */
    public static byte[] macKey(byte[] sid, byte[] isk) {
        return sha512(concat("CPaceMac".getBytes(java.nio.charset.StandardCharsets.US_ASCII), concat(sid, isk)));
    }

    /** {@code MAC(mac_key, lv_cat(Y,AD))} using HMAC-SHA-512, the confirmation tag {@code Ta}/{@code Tb}. */
    public static byte[] confirmationTag(byte[] macKey, byte[] y, byte[] ad) {
        try {
            Mac mac = Mac.getInstance("HmacSHA512");
            mac.init(new SecretKeySpec(macKey, "HmacSHA512"));
            return mac.doFinal(lvCat(y, ad));
        } catch (GeneralSecurityException e) {
            throw new NoiseException("HMAC-SHA-512 failed", e);
        }
    }

    // ---------------------------------------------------------------- string utility functions

    static byte[] prependLen(byte[] data) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int length = data.length;
        while (true) {
            if (length < 128) {
                out.write(length);
                break;
            }
            out.write((length & 0x7f) | 0x80);
            length >>>= 7;
        }
        try {
            out.write(data);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        return out.toByteArray();
    }

    static byte[] lvCat(byte[]... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] arg : args) {
            out.writeBytes(prependLen(arg));
        }
        return out.toByteArray();
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    private static byte[] sha512(byte[] data) {
        try {
            return java.security.MessageDigest.getInstance("SHA-512").digest(data);
        } catch (GeneralSecurityException e) {
            throw new NoiseException("SHA-512 failed", e);
        }
    }

    private static BigInteger littleEndianToBigInteger(byte[] le) {
        byte[] be = new byte[le.length];
        for (int i = 0; i < le.length; i++) {
            be[i] = le[le.length - 1 - i];
        }
        return new BigInteger(1, be);
    }

    private static byte[] bigIntegerToLittleEndian(BigInteger value, int length) {
        byte[] be = value.toByteArray();
        byte[] result = new byte[length];
        for (int i = 0; i < Math.min(be.length, length); i++) {
            result[i] = be[be.length - 1 - i];
        }
        return result;
    }
}
