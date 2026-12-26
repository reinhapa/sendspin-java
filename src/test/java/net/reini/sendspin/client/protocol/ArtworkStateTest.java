package net.reini.sendspin.client.protocol;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ArtworkStateTest {

    @Test
    void clientChannelsObjectRequestsOneAlbumChannel() {
        ArtworkState state = new ArtworkState();
        Map<String, Object> artwork = state.clientChannelsObject();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> channels = (List<Map<String, Object>>) artwork.get("channels");
        assertEquals(1, channels.size());
        assertEquals("album", channels.get(0).get("source"));
        assertEquals("jpeg", channels.get(0).get("format"));
    }

    @Test
    void completesTransferAcrossMultipleParts() {
        ArtworkState state = new ArtworkState();
        state.onAnnounce(0, 1000L, 6);
        assertNull(state.onPart(0, new byte[] {1, 2, 3}));
        ArtworkState.PendingImage completed = state.onPart(0, new byte[] {4, 5, 6});
        assertEquals(1000L, completed.timestamp());
        assertArrayEquals(new byte[] {1, 2, 3, 4, 5, 6}, completed.data());

        assertArrayEquals(new byte[] {1, 2, 3, 4, 5, 6}, state.applyPending(0, 1000L));
        assertArrayEquals(new byte[] {1, 2, 3, 4, 5, 6}, state.currentImage(0));
    }

    @Test
    void zeroSizedAnnounceCompletesImmediately() {
        ArtworkState state = new ArtworkState();
        state.onAnnounce(0, 1000L, 0);
        assertTrue(state.pendingTimestamp(0).isPresent());
        assertArrayEquals(new byte[0], state.applyPending(0, 1000L));
    }

    @Test
    void announceWhileInFlightIsRejected() {
        ArtworkState state = new ArtworkState();
        state.onAnnounce(0, 1000L, 4);
        assertThrows(IllegalStateException.class, () -> state.onAnnounce(0, 2000L, 4));
    }

    @Test
    void partWithoutTransferInFlightIsRejected() {
        ArtworkState state = new ArtworkState();
        assertThrows(IllegalStateException.class, () -> state.onPart(0, new byte[] {1}));
    }

    @Test
    void partExceedingTotalSizeIsRejected() {
        ArtworkState state = new ArtworkState();
        state.onAnnounce(0, 1000L, 2);
        assertThrows(IllegalStateException.class, () -> state.onPart(0, new byte[] {1, 2, 3}));
    }

    @Test
    void cancelDiscardsPendingImageWithoutAffectingCurrent() {
        ArtworkState state = new ArtworkState();
        state.onAnnounce(0, 1000L, 2);
        state.onPart(0, new byte[] {1, 2});
        state.applyPending(0, 1000L);

        state.onAnnounce(0, 2000L, 2);
        state.onCancel(0);
        assertTrue(state.pendingTimestamp(0).isEmpty());
        assertArrayEquals(new byte[] {1, 2}, state.currentImage(0));
    }

    @Test
    void applyPendingIgnoresSupersededTimestamp() {
        ArtworkState state = new ArtworkState();
        state.onAnnounce(0, 1000L, 0);
        state.onAnnounce(1, 2000L, 0); // different channel, doesn't interfere
        state.onCancel(0);
        assertNull(state.applyPending(0, 1000L));
    }

    @Test
    void streamStartClearsChannelGoingToNone() {
        ArtworkState state = new ArtworkState();
        state.applyStreamStart(List.of(channel("album", "jpeg", 512, 512)));
        state.onAnnounce(0, 1000L, 2);
        state.onPart(0, new byte[] {9, 9});
        state.applyPending(0, 1000L);
        assertArrayEquals(new byte[] {9, 9}, state.currentImage(0));

        state.applyStreamStart(List.of(channel("none", null, 0, 0)));
        assertNull(state.currentImage(0));
    }

    @Test
    void clearAllResetsEveryChannel() {
        ArtworkState state = new ArtworkState();
        state.applyStreamStart(List.of(channel("album", "jpeg", 512, 512)));
        state.onAnnounce(0, 1000L, 0);
        state.applyPending(0, 1000L);

        state.clearAll();
        assertNull(state.currentImage(0));
        assertTrue(state.pendingTimestamp(0).isEmpty());
    }

    private static Map<String, Object> channel(String source, String format, int width, int height) {
        Map<String, Object> channel = new LinkedHashMap<>();
        channel.put("source", source);
        if (format != null) {
            channel.put("format", format);
            channel.put("width", width);
            channel.put("height", height);
        }
        return channel;
    }
}
