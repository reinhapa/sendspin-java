package net.reini.sendspin.client.protocol;

/** First-byte message type tags used once the connection has switched to Noise transport mode. */
public final class BinaryType {
    public static final int JSON = 0;
    public static final int FRAGMENT = 1;
    public static final int PLAYER_AUDIO = 4;

    private BinaryType() {
    }
}
