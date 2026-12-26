package net.reini.sendspin.client.pairing;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * Validates {@link Cpace} against the X25519/SHA-512 reference test vectors from Appendix B.1 of
 * draft-irtf-cfrg-cpace-21.
 */
class CpaceTest {

    private static final HexFormat HEX = HexFormat.of();

    @Test
    void calculateGeneratorMatchesReferenceVector() {
        byte[] prs = "Password".getBytes(StandardCharsets.US_ASCII);
        byte[] ci = HEX.parseHex("0b415f696e69746961746f720b425f726573706f6e646572");
        byte[] sid = HEX.parseHex("7e4b4791d6a8ef019b936c79fb7f2c57");

        byte[] generator = Cpace.calculateGenerator(prs, ci, sid);

        assertArrayEquals(
                HEX.parseHex("d04bf6d41f6a289632a2e929fa29bebd51092512a7829fdde7d314b62f05a73f"),
                generator);
    }

    @Test
    void fullRoundTripMatchesReferenceVectors() {
        byte[] ya = HEX.parseHex("21b4f4bd9e64ed355c3eb676a28ebedaf6d8f17bdc365995b319097153044080");
        byte[] yb = HEX.parseHex("848b0779ff415f0af4ea14df9dd1d3c29ac41d836c7808896c4eba19c51ac40a");
        byte[] ada = "ADa".getBytes(StandardCharsets.US_ASCII);
        byte[] adb = "ADb".getBytes(StandardCharsets.US_ASCII);
        byte[] sid = HEX.parseHex("7e4b4791d6a8ef019b936c79fb7f2c57");
        byte[] generator = HEX.parseHex("d04bf6d41f6a289632a2e929fa29bebd51092512a7829fdde7d314b62f05a73f");

        byte[] Ya = Cpace.scalarMultVfy(ya, generator);
        byte[] Yb = Cpace.scalarMultVfy(yb, generator);
        assertArrayEquals(
                HEX.parseHex("1d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f32"), Ya);
        assertArrayEquals(
                HEX.parseHex("248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea32185623"), Yb);

        byte[] kFromA = Cpace.scalarMultVfy(ya, Yb);
        byte[] kFromB = Cpace.scalarMultVfy(yb, Ya);
        assertNotNull(kFromA);
        assertArrayEquals(kFromA, kFromB);
        byte[] expectedK =
                HEX.parseHex("5b067effbdc0b2a0e1d907b21ebb25cfedb96a852179a847c37e43ee71322c6b");
        assertArrayEquals(expectedK, kFromA);

        byte[] iskA = Cpace.isk(sid, kFromA, Ya, ada, Yb, adb);
        byte[] iskB = Cpace.isk(sid, kFromB, Ya, ada, Yb, adb);
        assertArrayEquals(iskA, iskB);
        byte[] expectedIsk = HEX.parseHex(
                "6e19b875f7a561d6b3ca3dbb9ef42ac55de3e717881018204b8922b4d5e53bb2aa82c300bea7b65d2b671da71922ddf6472301b79bc270adfa8bf413285f2263");
        assertArrayEquals(expectedIsk, iskA);
    }
}
