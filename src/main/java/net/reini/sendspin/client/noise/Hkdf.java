package net.reini.sendspin.client.noise;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** HKDF as specified by the Noise Protocol Framework (based on HMAC-SHA256). */
final class Hkdf {

    private Hkdf() {
    }

    static byte[][] hkdf(byte[] chainingKey, byte[] inputKeyMaterial, int numOutputs) {
        try {
            byte[] tempKey = hmac(chainingKey, inputKeyMaterial);
            byte[] output1 = hmac(tempKey, new byte[]{0x01});
            if (numOutputs == 1) {
                return new byte[][]{output1};
            }
            byte[] output2 = hmac(tempKey, concat(output1, new byte[]{0x02}));
            if (numOutputs == 2) {
                return new byte[][]{output1, output2};
            }
            byte[] output3 = hmac(tempKey, concat(output2, new byte[]{0x03}));
            return new byte[][]{output1, output2, output3};
        } catch (GeneralSecurityExceptionWrapper e) {
            throw new IllegalStateException(e.getCause());
        }
    }

    private static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new GeneralSecurityExceptionWrapper(e);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    private static final class GeneralSecurityExceptionWrapper extends RuntimeException {
        GeneralSecurityExceptionWrapper(Throwable cause) {
            super(cause);
        }
    }
}
