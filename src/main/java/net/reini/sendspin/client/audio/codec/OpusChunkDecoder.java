package net.reini.sendspin.client.audio.codec;

import io.github.jaredmdobson.concentus.OpusDecoder;
import io.github.jaredmdobson.concentus.OpusException;
import io.github.jaredmdobson.concentus.OpusPacketInfo;

/**
 * Decodes {@code 'opus'}-codec audio chunks (exactly one Opus packet per chunk, per the
 * {@code player@v1} role) into little-endian signed 16-bit PCM bytes, using the pure-Java
 * Concentus Opus decoder.
 */
public final class OpusChunkDecoder {

    private final OpusDecoder decoder;
    private final int sampleRate;
    private final int channels;

    public OpusChunkDecoder(int sampleRate, int channels) throws OpusException {
        this.sampleRate = sampleRate;
        this.channels = channels;
        this.decoder = new OpusDecoder(sampleRate, channels);
    }

    /** Decodes one Opus packet into interleaved little-endian 16-bit PCM bytes. */
    public byte[] decode(byte[] packet) throws OpusException {
        int frameSize = OpusPacketInfo.getNumSamples(packet, 0, packet.length, sampleRate);
        byte[] pcm = new byte[frameSize * channels * 2];
        decoder.decode(packet, 0, packet.length, pcm, 0, frameSize, false);
        return pcm;
    }
}
