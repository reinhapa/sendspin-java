package net.reini.sendspin.client.audio.codec;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.SequenceInputStream;
import org.jflac.FLACDecoder;
import org.jflac.PCMProcessor;
import org.jflac.metadata.StreamInfo;
import org.jflac.util.ByteData;

/**
 * Decodes {@code 'flac'}-codec audio chunks (one or more complete FLAC frames per chunk, per the
 * {@code player@v1} role) into little-endian signed PCM bytes, using the pure-Java jFLAC decoder.
 *
 * <p>Every FLAC chunk is self-contained: each call prefixes the chunk's frame bytes with the
 * {@code codec_header} (the {@code fLaC} stream marker plus STREAMINFO block, decoded once from
 * {@code stream/start}) and runs a fresh {@link FLACDecoder} over the concatenation, which avoids
 * having to keep a decoder thread alive across chunks.
 */
public final class FlacChunkDecoder {

    private final byte[] streamHeader;

    public FlacChunkDecoder(byte[] codecHeader) {
        this.streamHeader = codecHeader.clone();
    }

    /** Decodes one chunk's complete FLAC frame(s) into interleaved little-endian PCM bytes. */
    public byte[] decode(byte[] frameBytes) throws IOException {
        ByteArrayOutputStream pcm = new ByteArrayOutputStream(frameBytes.length * 4);
        FLACDecoder decoder = new FLACDecoder(
                new SequenceInputStream(new ByteArrayInputStream(streamHeader), new ByteArrayInputStream(frameBytes)));
        decoder.addPCMProcessor(new PCMProcessor() {
            @Override
            public void processStreamInfo(StreamInfo info) {
                // The format was already negotiated via stream/start; nothing to do here.
            }

            @Override
            public void processPCM(ByteData data) {
                pcm.write(data.getData(), 0, data.getLen());
            }
        });
        decoder.decode();
        return pcm.toByteArray();
    }
}
