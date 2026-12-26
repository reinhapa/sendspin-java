package net.reini.sendspin.client.noise;

/** Signals a failure of the Noise handshake or transport cipher. */
public final class NoiseException extends RuntimeException {

    public NoiseException(String message) {
        super(message);
    }

    public NoiseException(String message, Throwable cause) {
        super(message, cause);
    }
}
