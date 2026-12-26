package net.reini.sendspin.client.protocol;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.Map;
import org.junit.jupiter.api.Test;

class MetadataStateTest {

    @Test
    void appliesAllFields() {
        MetadataState state = new MetadataState();
        state.apply(Map.of(
                "timestamp", 1_000_000L,
                "title", "Song Title",
                "artist", "The Artist",
                "album_artist", "The Album Artist",
                "album", "The Album",
                "year", 2024,
                "track", 3,
                "progress", Map.of(
                        "track_progress", 15_000L,
                        "track_duration", 240_000L,
                        "playback_speed", 1000L)));

        assertEquals(1_000_000L, state.timestamp());
        assertEquals("Song Title", state.title());
        assertEquals("The Artist", state.artist());
        assertEquals("The Album Artist", state.albumArtist());
        assertEquals("The Album", state.album());
        assertEquals(2024, state.year());
        assertEquals(3, state.track());
        assertEquals(15_000L, state.trackProgressMs());
        assertEquals(240_000L, state.trackDurationMs());
        assertEquals(1000L, state.playbackSpeed());
    }

    @Test
    void omittingProgressClearsPosition() {
        MetadataState state = new MetadataState();
        state.apply(Map.of("timestamp", 1L, "progress", Map.of("track_progress", 1L, "track_duration", 2L,
                "playback_speed", 1000L)));
        assertEquals(1L, state.trackProgressMs());

        state.apply(Map.of("timestamp", 2L, "title", "New Track"));
        assertNull(state.trackProgressMs());
        assertNull(state.trackDurationMs());
        assertNull(state.playbackSpeed());
        assertEquals("New Track", state.title());
    }

    @Test
    void absentOptionalFieldsAreNull() {
        MetadataState state = new MetadataState();
        state.apply(Map.of("timestamp", 42L));
        assertNull(state.title());
        assertNull(state.artist());
        assertNull(state.albumArtist());
        assertNull(state.album());
        assertNull(state.year());
        assertNull(state.track());
        assertNull(state.trackProgressMs());
    }
}
