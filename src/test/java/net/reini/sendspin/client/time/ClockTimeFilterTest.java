package net.reini.sendspin.client.time;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class ClockTimeFilterTest {

    @Test
    void firstMeasurementSetsOffsetDirectly() {
        ClockTimeFilter filter = new ClockTimeFilter();
        // Server clock is exactly 1_000_000us (1s) ahead of the client clock, zero-latency exchange.
        ClockTimeFilter.Measurement m = ClockTimeFilter.measure(1_000_000L, 2_000_010L, 2_000_010L, 1_000_020L);
        filter.update(m);
        assertEquals(1, filter.count());
        assertEquals(2_000_000L, filter.computeServerTime(1_000_000L));
    }

    @Test
    void convergesOffsetAfterSeveralMeasurements() {
        ClockTimeFilter filter = new ClockTimeFilter();
        long trueOffsetUs = 5_000_000L; // server is 5s ahead of client
        long t = 0;
        for (int i = 0; i < 20; i++) {
            long clientTransmitted = t;
            long serverReceived = clientTransmitted + trueOffsetUs + 500;
            long serverTransmitted = serverReceived + 100;
            long clientReceived = clientTransmitted + 1200;
            filter.update(ClockTimeFilter.measure(clientTransmitted, serverReceived, serverTransmitted, clientReceived));
            t += 1_000_000L; // 1 second between bursts
        }
        long clientNow = t;
        long estimatedServerNow = filter.computeServerTime(clientNow);
        long expected = clientNow + trueOffsetUs;
        assertTrue(Math.abs(estimatedServerNow - expected) < 50_000,
                "expected offset close to " + expected + " but was " + estimatedServerNow);
    }
}
