package net.reini.sendspin.client.time;

/**
 * Two-dimensional Kalman filter for clock synchronization, as specified by the Sendspin protocol
 * (section on clock synchronization). Tracks the server-minus-client clock {@code offset} and its
 * {@code drift}, both in microseconds / microseconds-per-microsecond.
 */
public final class ClockTimeFilter {

    private static final double PROCESS_STD_DEV = 0.0;
    private static final double DRIFT_PROCESS_STD_DEV = 1e-11;
    private static final double FORGET_FACTOR = 2.0;
    private static final double ADAPTIVE_CUTOFF = 3.0;
    private static final int MIN_SAMPLES = 100;
    private static final double DRIFT_SIGNIFICANCE_THRESHOLD = 2.0;
    private static final double MAX_ERROR_SCALE = 0.5;

    private double offset;
    private double drift;
    private double pOo = Double.POSITIVE_INFINITY;
    private double pOd;
    private double pDd;
    private long lastUpdate;
    private int count;
    private boolean useDrift;

    /** A single raw clock measurement, derived from one {@code client/time}/{@code server/time} exchange. */
    public record Measurement(long measurement, long maxError, long timeAdded) {
    }

    public static Measurement measure(long clientTransmitted, long serverReceived, long serverTransmitted,
            long clientReceived) {
        long measurement = ((serverReceived - clientTransmitted) + (serverTransmitted - clientReceived)) / 2;
        long maxError = ((clientReceived - clientTransmitted) - (serverTransmitted - serverReceived)) / 2;
        return new Measurement(measurement, maxError, clientReceived);
    }

    public synchronized void update(Measurement m) {
        if (m.maxError() <= 0) {
            return;
        }
        if (m.timeAdded() <= lastUpdate && count > 0) {
            return;
        }
        long dt = m.timeAdded() - lastUpdate;
        lastUpdate = m.timeAdded();
        double r = Math.pow(MAX_ERROR_SCALE * m.maxError(), 2);

        if (count == 0) {
            offset = m.measurement();
            pOo = r;
            drift = 0;
            count = 1;
            return;
        }
        if (count == 1) {
            drift = dt == 0 ? 0 : (m.measurement() - offset) / (double) dt;
            pDd = dt == 0 ? 0 : (pOo + r) / ((double) dt * dt);
            offset = m.measurement();
            pOo = r;
            count = 2;
            return;
        }

        double offsetP = offset + drift * dt;
        double pOoP = pOo + 2 * pOd * dt + pDd * dt * dt + PROCESS_STD_DEV * PROCESS_STD_DEV * dt;
        double pOdP = pOd + pDd * dt;
        double pDdP = pDd + DRIFT_PROCESS_STD_DEV * DRIFT_PROCESS_STD_DEV * dt;

        double y = m.measurement() - offsetP;
        if (count < MIN_SAMPLES) {
            count++;
        } else if (Math.abs(y) > ADAPTIVE_CUTOFF * m.maxError()) {
            pOoP *= FORGET_FACTOR * FORGET_FACTOR;
            pOdP *= FORGET_FACTOR * FORGET_FACTOR;
            pDdP *= FORGET_FACTOR * FORGET_FACTOR;
        }

        double s = pOoP + r;
        double kO = pOoP / s;
        double kD = pOdP / s;
        offset = offsetP + kO * y;
        drift = drift + kD * y;
        pOo = pOoP - kO * pOoP;
        pOd = pOdP - kD * pOoP;
        pDd = pDdP - kD * pOdP;

        useDrift = drift * drift > DRIFT_SIGNIFICANCE_THRESHOLD * DRIFT_SIGNIFICANCE_THRESHOLD * pDd;
    }

    public synchronized int count() {
        return count;
    }

    public synchronized long computeServerTime(long clientTime) {
        double d = useDrift ? drift : 0;
        return clientTime + Math.round(offset + d * (clientTime - lastUpdate));
    }

    public synchronized long computeClientTime(long serverTime) {
        double d = useDrift ? drift : 0;
        return Math.round((serverTime - offset + d * lastUpdate) / (1 + d));
    }
}
