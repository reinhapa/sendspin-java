package net.reini.sendspin.client.protocol;

import java.util.Map;

/**
 * Holds the currently-applied {@code metadata} object of the {@code metadata@v1} role, as sent by
 * the server in {@code server/state}. See the metadata role specification for the full field
 * semantics (title/artist/album/year/track plus optional {@code progress}).
 */
public final class MetadataState {

    private volatile long timestamp;
    private volatile String title;
    private volatile String artist;
    private volatile String albumArtist;
    private volatile String album;
    private volatile Integer year;
    private volatile Integer track;
    private volatile Long trackProgressMs;
    private volatile Long trackDurationMs;
    private volatile Long playbackSpeed;

    /** Replaces the current state with the given {@code metadata} object (already due for display). */
    public void apply(Map<String, Object> metadata) {
        timestamp = ((Number) metadata.get("timestamp")).longValue();
        title = (String) metadata.get("title");
        artist = (String) metadata.get("artist");
        albumArtist = (String) metadata.get("album_artist");
        album = (String) metadata.get("album");
        year = toInteger(metadata.get("year"));
        track = toInteger(metadata.get("track"));
        @SuppressWarnings("unchecked")
        Map<String, Object> progress = (Map<String, Object>) metadata.get("progress");
        if (progress == null) {
            trackProgressMs = null;
            trackDurationMs = null;
            playbackSpeed = null;
        } else {
            trackProgressMs = toLong(progress.get("track_progress"));
            trackDurationMs = toLong(progress.get("track_duration"));
            playbackSpeed = toLong(progress.get("playback_speed"));
        }
    }

    private static Integer toInteger(Object value) {
        return value == null ? null : ((Number) value).intValue();
    }

    private static Long toLong(Object value) {
        return value == null ? null : ((Number) value).longValue();
    }

    public long timestamp() {
        return timestamp;
    }

    public String title() {
        return title;
    }

    public String artist() {
        return artist;
    }

    public String albumArtist() {
        return albumArtist;
    }

    public String album() {
        return album;
    }

    public Integer year() {
        return year;
    }

    public Integer track() {
        return track;
    }

    public Long trackProgressMs() {
        return trackProgressMs;
    }

    public Long trackDurationMs() {
        return trackDurationMs;
    }

    public Long playbackSpeed() {
        return playbackSpeed;
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        if (title != null) {
            sb.append(title);
        }
        if (artist != null) {
            sb.append(sb.length() > 0 ? " - " : "").append(artist);
        }
        if (album != null) {
            sb.append(" (").append(album).append(')');
        }
        if (trackProgressMs != null && trackDurationMs != null) {
            sb.append(" [").append(trackProgressMs).append('/').append(trackDurationMs).append("ms]");
        }
        return sb.length() == 0 ? "(no metadata)" : sb.toString();
    }
}
