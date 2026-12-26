package net.reini.sendspin.client.noise;

/** The two Noise cipher suites supported by the Sendspin protocol. */
public enum CipherSuite {

    CHACHA20_POLY1305("25519_ChaChaPoly_SHA256", "Noise_KKpsk2_25519_ChaChaPoly_SHA256"),
    AES_256_GCM("25519_AESGCM_SHA256", "Noise_KKpsk2_25519_AESGCM_SHA256");

    private final String wireName;
    private final String protocolName;

    CipherSuite(String wireName, String protocolName) {
        this.wireName = wireName;
        this.protocolName = protocolName;
    }

    public String wireName() {
        return wireName;
    }

    public String protocolName() {
        return protocolName;
    }

    public static CipherSuite byWireName(String name) {
        for (CipherSuite suite : values()) {
            if (suite.wireName.equals(name)) {
                return suite;
            }
        }
        throw new IllegalArgumentException("unsupported suite: " + name);
    }
}
