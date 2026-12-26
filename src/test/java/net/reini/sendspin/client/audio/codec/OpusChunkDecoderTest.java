package net.reini.sendspin.client.audio.codec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.jaredmdobson.concentus.OpusApplication;
import io.github.jaredmdobson.concentus.OpusEncoder;
import org.junit.jupiter.api.Test;

class OpusChunkDecoderTest {

    @Test
    void decodesEncodedOpusPacketIntoPcm() throws Exception {
        int sampleRate = 48000;
        int channels = 2;
        int frameSize = 960; // 20ms at 48kHz
        short[] samples = new short[frameSize * channels];
        for (int i = 0; i < frameSize; i++) {
            short sample = (short) (Math.sin(2 * Math.PI * 440 * i / sampleRate) * 10000);
            samples[i * 2] = sample;
            samples[i * 2 + 1] = sample;
        }

        OpusEncoder encoder = new OpusEncoder(sampleRate, channels, OpusApplication.OPUS_APPLICATION_AUDIO);
        byte[] packetBuffer = new byte[4000];
        int packetLength = encoder.encode(samples, 0, frameSize, packetBuffer, 0, packetBuffer.length);
        byte[] packet = new byte[packetLength];
        System.arraycopy(packetBuffer, 0, packet, 0, packetLength);

        OpusChunkDecoder decoder = new OpusChunkDecoder(sampleRate, channels);
        byte[] pcm = decoder.decode(packet);

        assertNotNull(pcm);
        assertEquals(frameSize * channels * 2, pcm.length);
        boolean anyNonZero = false;
        for (byte b : pcm) {
            if (b != 0) {
                anyNonZero = true;
                break;
            }
        }
        assertTrue(anyNonZero, "decoded PCM should not be all-silent");
    }
}
