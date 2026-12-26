package net.reini.sendspin.client.protocol;

import java.io.ByteArrayOutputStream;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;

/**
 * Holds per-channel state of the {@code artwork@v1} role: the client's requested channel
 * configuration (sent in {@code client/state}), the server's echoed stream configuration (received
 * in {@code stream/start}), and the binary-transfer state machine (announce/part/cancel) producing
 * each channel's current/pending image. See the artwork role specification for the full wire-format
 * and sequencing rules; this class does not itself decide when to apply a completed/scheduled
 * image, leaving clock-based scheduling to the caller.
 */
public final class ArtworkState {

    /** Number of artwork channels the wire format supports (binary types 8-11, channel 0-3). */
    public static final int MAX_CHANNELS = 4;

    private final ChannelConfig[] serverConfig = new ChannelConfig[MAX_CHANNELS];
    private final byte[][] currentImage = new byte[MAX_CHANNELS][];
    private final PendingImage[] pendingImage = new PendingImage[MAX_CHANNELS];

    private int inFlightChannel = -1;
    private long inFlightTimestamp;
    private int inFlightTotalSize;
    private ByteArrayOutputStream inFlightData;

    /** Builds the {@code artwork} object for {@code client/state}: a single channel requesting album art. */
    public Map<String, Object> clientChannelsObject() {
        Map<String, Object> channel = new LinkedHashMap<>();
        channel.put("source", "album");
        channel.put("format", "jpeg");
        channel.put("width", 512);
        channel.put("height", 512);
        Map<String, Object> artwork = new LinkedHashMap<>();
        artwork.put("channels", List.of(channel));
        return artwork;
    }

    /**
     * Applies the server's {@code stream/start} artwork {@code channels} array. A channel index the
     * array does not cover, or whose {@code source} is {@code 'none'}, is not streamed; if it was
     * previously streamed, its current/pending image is cleared immediately, per spec.
     */
    public void applyStreamStart(List<Map<String, Object>> channels) {
        for (int i = 0; i < MAX_CHANNELS; i++) {
            Map<String, Object> channel = channels != null && i < channels.size() ? channels.get(i) : null;
            String source = channel == null ? "none" : String.valueOf(channel.getOrDefault("source", "none"));
            boolean wasActive = serverConfig[i] != null;
            if ("none".equals(source)) {
                serverConfig[i] = null;
                if (wasActive) {
                    clearChannel(i);
                }
            } else {
                serverConfig[i] = new ChannelConfig(source,
                        String.valueOf(channel.get("format")),
                        ((Number) channel.get("width")).intValue(),
                        ((Number) channel.get("height")).intValue());
            }
        }
    }

    private void clearChannel(int channel) {
        currentImage[channel] = null;
        pendingImage[channel] = null;
    }

    /** Clears every channel's current/pending image, per {@code stream/end} for the {@code artwork} role. */
    public void clearAll() {
        for (int i = 0; i < MAX_CHANNELS; i++) {
            clearChannel(i);
        }
        inFlightChannel = -1;
        inFlightData = null;
    }

    /** Handles an announce message: discards the channel's pending image and starts a new transfer. */
    public void onAnnounce(int channel, long timestamp, long totalSize) {
        if (inFlightChannel != -1) {
            throw new IllegalStateException("artwork announce received while a transfer is in flight");
        }
        pendingImage[channel] = null;
        if (totalSize == 0) {
            pendingImage[channel] = new PendingImage(timestamp, new byte[0]);
            return;
        }
        inFlightChannel = channel;
        inFlightTimestamp = timestamp;
        inFlightTotalSize = (int) totalSize;
        inFlightData = new ByteArrayOutputStream();
    }

    /** Handles a part message, returning the now-complete pending image, or {@code null} if still incomplete. */
    public PendingImage onPart(int channel, byte[] data) {
        if (inFlightChannel == -1 || inFlightChannel != channel) {
            throw new IllegalStateException(
                    "artwork part received with no transfer in flight on that channel");
        }
        if (inFlightData.size() + data.length > inFlightTotalSize) {
            throw new IllegalStateException("artwork part would extend past total_size");
        }
        inFlightData.writeBytes(data);
        if (inFlightData.size() == inFlightTotalSize) {
            PendingImage image = new PendingImage(inFlightTimestamp, inFlightData.toByteArray());
            pendingImage[channel] = image;
            inFlightChannel = -1;
            inFlightData = null;
            return image;
        }
        return null;
    }

    /** Handles a cancel message: discards the channel's pending image; the current image is unaffected. */
    public void onCancel(int channel) {
        if (inFlightChannel == channel) {
            inFlightChannel = -1;
            inFlightData = null;
        }
        pendingImage[channel] = null;
    }

    /** Returns the channel's pending image timestamp (server clock, microseconds), if any. */
    public OptionalLong pendingTimestamp(int channel) {
        PendingImage pending = pendingImage[channel];
        return pending == null ? OptionalLong.empty() : OptionalLong.of(pending.timestamp());
    }

    /**
     * Promotes the channel's pending image to current, provided it is still the one scheduled for
     * {@code expectedTimestamp} (an announce/cancel may have superseded it since scheduling).
     * Returns the now-current image data, or {@code null} if nothing was applied.
     */
    public byte[] applyPending(int channel, long expectedTimestamp) {
        PendingImage pending = pendingImage[channel];
        if (pending == null || pending.timestamp() != expectedTimestamp) {
            return null;
        }
        pendingImage[channel] = null;
        currentImage[channel] = pending.data();
        return pending.data();
    }

    public byte[] currentImage(int channel) {
        return currentImage[channel];
    }

    /** Server-echoed configuration for a channel, or {@code null} if the channel is not currently streamed. */
    public record ChannelConfig(String source, String format, int width, int height) {
    }

    /** A completed, not-yet-applied image awaiting its scheduled display timestamp. */
    public record PendingImage(long timestamp, byte[] data) {
    }
}
