package net.reini.sendspin.client.protocol;

/** First-byte message type tags used once the connection has switched to Noise transport mode. */
public final class BinaryType {
    public static final int JSON = 0;
    public static final int FRAGMENT = 1;
    public static final int PLAYER_AUDIO = 4;
    /** First of the four artwork-channel types (8-11, one per channel 0-3). */
    public static final int ARTWORK_CHANNEL_BASE = 8;

    private BinaryType() {
    }
}
