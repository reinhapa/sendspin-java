package net.reini.sendspin.client.pairing;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A client-side <a href="#pairing-window">pairing window</a>: a gesture-gated state admitting
 * code-based pairing attempts. {@link #open()} is meant to be triggered only by a deliberate
 * operator gesture (a button press, a CLI command, etc.) - never automatically by network input.
 */
public final class PairingWindow {

    /** Recommended window lifetime, from opening, without pausing during attempts. */
    public static final Duration LIFETIME = Duration.ofMinutes(5);
    /** The window is exhausted once it has counted this many static pairing code attempts. */
    public static final int MAX_STATIC_ATTEMPTS = 5;
    /** The round limit in the dynamic pairing code flow. */
    public static final int MAX_DYNAMIC_ROUNDS = 20;

    private final AtomicInteger staticAttempts = new AtomicInteger();
    private final AtomicInteger dynamicRounds = new AtomicInteger();
    private volatile long openedAtNanos = -1;

    /** Opens the window (or restarts it), resetting its attempt/round counters. */
    public synchronized void open() {
        openedAtNanos = System.nanoTime();
        staticAttempts.set(0);
        dynamicRounds.set(0);
    }

    /** Closes the window immediately (operator cancellation, or a completed pairing). */
    public synchronized void close() {
        openedAtNanos = -1;
    }

    public synchronized boolean isOpen() {
        if (openedAtNanos < 0) {
            return false;
        }
        if (System.nanoTime() - openedAtNanos > LIFETIME.toNanos()) {
            openedAtNanos = -1;
            return false;
        }
        return true;
    }

    /** Counts a static pairing code attempt; returns {@code false} once exhausted. */
    public boolean admitStaticAttempt() {
        return isOpen() && staticAttempts.incrementAndGet() <= MAX_STATIC_ATTEMPTS;
    }

    /** Counts a dynamic pairing code round; returns {@code false} at the round limit. */
    public boolean admitDynamicRound() {
        return isOpen() && dynamicRounds.incrementAndGet() <= MAX_DYNAMIC_ROUNDS;
    }
}
