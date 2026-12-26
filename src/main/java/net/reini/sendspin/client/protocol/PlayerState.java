package net.reini.sendspin.client.protocol;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Mutable local state of the {@code player@v1} role, mirrored to the server via {@code client/state}. */
public final class PlayerState {

    private volatile int volume = 70;
    private volatile boolean muted;
    private volatile int outputDelayMs = 0;
    private volatile int requiredLeadTimeMs = 200;
    private volatile int minBufferMs = 100;

    public int volume() {
        return volume;
    }

    public void setVolume(int volume) {
        this.volume = Math.max(0, Math.min(100, volume));
    }

    public boolean muted() {
        return muted;
    }

    public void setMuted(boolean muted) {
        this.muted = muted;
    }

    public int outputDelayMs() {
        return outputDelayMs;
    }

    public void setOutputDelayMs(int outputDelayMs) {
        this.outputDelayMs = Math.max(0, Math.min(5000, outputDelayMs));
    }

    public int requiredLeadTimeMs() {
        return requiredLeadTimeMs;
    }

    public int minBufferMs() {
        return minBufferMs;
    }

    /** Builds the {@code player} object for a {@code client/state} message. */
    public Map<String, Object> toJson() {
        Map<String, Object> player = new LinkedHashMap<>();
        player.put("volume", volume);
        player.put("muted", muted);
        player.put("output_delay_ms", outputDelayMs);
        player.put("required_lead_time_ms", requiredLeadTimeMs);
        player.put("min_buffer_ms", minBufferMs);
        player.put("supported_commands", List.of("volume", "mute", "set_output_delay"));
        Map<String, Object> format = new LinkedHashMap<>();
        format.put("codec", "pcm");
        format.put("channels", 2);
        format.put("sample_rate", 48000);
        format.put("bit_depth", 16);
        player.put("format", format);
        return player;
    }
}
