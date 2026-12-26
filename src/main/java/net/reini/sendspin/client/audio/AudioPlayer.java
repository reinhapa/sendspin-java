package net.reini.sendspin.client.audio;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import javax.sound.sampled.AudioFormat;
import javax.sound.sampled.AudioSystem;
import javax.sound.sampled.DataLine;
import javax.sound.sampled.LineUnavailableException;
import javax.sound.sampled.Mixer;
import javax.sound.sampled.SourceDataLine;

/**
 * Plays synchronized PCM audio chunks through the platform's default audio output, using only the
 * {@code javax.sound.sampled} API that ships with the JDK.
 *
 * <p>Each chunk carries the server-clock timestamp at which its first sample must sound. Chunks are
 * queued and a dedicated player thread blocks (using the client-clock equivalent of that timestamp)
 * until it is time to write each chunk to the {@link SourceDataLine}.
 */
public final class AudioPlayer implements AutoCloseable {

    /** A decoded PCM chunk together with the client-clock nanoTime at which it must start playing. */
    public record Chunk(long playAtNanoTime, byte[] pcm) {
    }

    private final LinkedBlockingQueue<Chunk> queue = new LinkedBlockingQueue<>();
    private final Thread playerThread;
    private final Mixer.Info outputMixer;
    private volatile boolean closed;
    private volatile SourceDataLine line;
    private volatile AudioFormat currentFormat;
    private volatile double volume = 1.0;
    private volatile boolean muted;

    public AudioPlayer() {
        this(null);
    }

    /**
     * @param outputMixer the output device (mixer) to play through, or {@code null} to use the
     *     platform's default audio output
     */
    public AudioPlayer(Mixer.Info outputMixer) {
        this.outputMixer = outputMixer;
        this.playerThread = new Thread(this::run, "sendspin-audio-player");
        this.playerThread.setDaemon(true);
        this.playerThread.start();
    }

    /** Lists the available audio output devices (mixers exposing at least one {@link SourceDataLine}). */
    public static List<Mixer.Info> availableOutputDevices() {
        List<Mixer.Info> result = new ArrayList<>();
        for (Mixer.Info info : AudioSystem.getMixerInfo()) {
            Mixer mixer = AudioSystem.getMixer(info);
            if (mixer.getSourceLineInfo(new DataLine.Info(SourceDataLine.class, null)).length > 0) {
                result.add(info);
            }
        }
        return result;
    }

    public void setFormat(int sampleRate, int channels, int bitDepth) {
        AudioFormat format = new AudioFormat(AudioFormat.Encoding.PCM_SIGNED, sampleRate, bitDepth, channels,
                channels * (bitDepth / 8), sampleRate, false);
        reopenLine(format);
    }

    private synchronized void reopenLine(AudioFormat format) {
        if (currentFormat != null && currentFormat.matches(format) && line != null) {
            return;
        }
        closeLine();
        try {
            DataLine.Info info = new DataLine.Info(SourceDataLine.class, format);
            SourceDataLine newLine = (SourceDataLine) (outputMixer != null
                    ? AudioSystem.getMixer(outputMixer).getLine(info)
                    : AudioSystem.getLine(info));
            newLine.open(format);
            newLine.start();
            this.line = newLine;
            this.currentFormat = format;
        } catch (LineUnavailableException e) {
            throw new IllegalStateException("no audio output line available for " + format, e);
        }
    }

    private synchronized void closeLine() {
        if (line != null) {
            line.drain();
            line.close();
            line = null;
        }
    }

    public void setVolume(int percent0To100) {
        this.volume = Math.pow(Math.max(0, Math.min(100, percent0To100)) / 100.0, 1.5);
    }

    public void setMuted(boolean muted) {
        this.muted = muted;
    }

    /** Enqueues a chunk to be played once {@code playAtNanoTime} (client {@link System#nanoTime()}) arrives. */
    public void enqueue(long playAtNanoTime, byte[] pcm) {
        if (!closed) {
            queue.add(new Chunk(playAtNanoTime, pcm));
        }
    }

    /** Discards all buffered chunks not yet played, e.g. on {@code stream/clear} or {@code stream/end}. */
    public void clear() {
        queue.clear();
    }

    private void run() {
        while (!closed) {
            try {
                Chunk chunk = queue.take();
                long waitNanos = chunk.playAtNanoTime() - System.nanoTime();
                if (waitNanos > 0) {
                    long millis = waitNanos / 1_000_000;
                    int nanos = (int) (waitNanos % 1_000_000);
                    Thread.sleep(millis, nanos);
                }
                SourceDataLine current = line;
                if (current != null) {
                    byte[] data = muted ? new byte[chunk.pcm().length] : applyVolume(chunk.pcm(), current.getFormat());
                    current.write(data, 0, data.length);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private byte[] applyVolume(byte[] pcm, AudioFormat format) {
        if (volume >= 0.999) {
            return pcm;
        }
        byte[] result = pcm.clone();
        int bytesPerSample = format.getSampleSizeInBits() / 8;
        if (bytesPerSample == 2) {
            for (int i = 0; i + 1 < result.length; i += 2) {
                int sample = (short) ((result[i] & 0xFF) | (result[i + 1] << 8));
                sample = (int) Math.round(sample * volume);
                sample = Math.max(Short.MIN_VALUE, Math.min(Short.MAX_VALUE, sample));
                result[i] = (byte) (sample & 0xFF);
                result[i + 1] = (byte) ((sample >> 8) & 0xFF);
            }
        }
        return result;
    }

    @Override
    public void close() {
        closed = true;
        playerThread.interrupt();
        closeLine();
    }
}
