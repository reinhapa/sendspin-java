package net.reini.sendspin.client.transport.server;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.net.http.WebSocket;

/**
 * A minimal, dependency-free RFC 6455 WebSocket <em>server</em>-side endpoint, backed by an
 * already-upgraded raw {@link Socket}, implementing the pure-JDK {@link WebSocket} client
 * interface so that {@link net.reini.sendspin.client.transport.SendspinClient} can reuse the exact
 * same {@link WebSocket.Listener} protocol handling for inbound (server-initiated) connections as
 * it does for outbound ones via {@link java.net.http.HttpClient}.
 *
 * <p>As the WebSocket <em>server</em> side, outgoing frames are sent unmasked and incoming frames
 * are expected to be masked (unmasked by this class before being delivered to the listener). Only
 * the framing needed by the Sendspin protocol is implemented: text/binary data frames (with
 * fragmentation support) and ping/pong/close control frames.
 */
public final class RawServerWebSocket implements WebSocket {

    private final Socket socket;
    private final InputStream in;
    private final OutputStream out;
    private final WebSocket.Listener listener;
    private final AtomicBoolean outputClosed = new AtomicBoolean();
    private final AtomicBoolean inputClosed = new AtomicBoolean();
    private final Object writeLock = new Object();
    private final Thread readerThread;

    public RawServerWebSocket(Socket socket, WebSocket.Listener listener) throws IOException {
        this.socket = socket;
        this.in = socket.getInputStream();
        this.out = socket.getOutputStream();
        this.listener = listener;
        this.readerThread = new Thread(this::readLoop, "sendspin-ws-server-reader");
        this.readerThread.setDaemon(true);
    }

    /** Invokes {@code onOpen} and starts reading frames from the socket in a background thread. */
    public void start() {
        listener.onOpen(this);
        readerThread.start();
    }

    private void readLoop() {
        try {
            int fragmentOpcode = -1;
            while (!inputClosed.get()) {
                Frame frame = readFrame();
                if (frame == null) {
                    break;
                }
                switch (frame.opcode) {
                    case 0x1, 0x2 -> {
                        fragmentOpcode = frame.fin ? -1 : frame.opcode;
                        deliver(frame.opcode, frame.payload, frame.fin);
                    }
                    case 0x0 -> {
                        if (fragmentOpcode == -1) {
                            throw new IOException("unexpected continuation frame");
                        }
                        deliver(fragmentOpcode, frame.payload, frame.fin);
                        if (frame.fin) {
                            fragmentOpcode = -1;
                        }
                    }
                    case 0x8 -> {
                        inputClosed.set(true);
                        int statusCode = NORMAL_CLOSURE;
                        String reason = "";
                        if (frame.payload.length >= 2) {
                            statusCode = ((frame.payload[0] & 0xFF) << 8) | (frame.payload[1] & 0xFF);
                            reason = new String(frame.payload, 2, frame.payload.length - 2, StandardCharsets.UTF_8);
                        }
                        listener.onClose(this, statusCode, reason);
                        closeSocket();
                        return;
                    }
                    case 0x9 -> {
                        sendPong(ByteBuffer.wrap(frame.payload)).join();
                        listener.onPing(this, ByteBuffer.wrap(frame.payload));
                    }
                    case 0xA -> listener.onPong(this, ByteBuffer.wrap(frame.payload));
                    default -> { /* ignore unknown opcodes */ }
                }
            }
        } catch (IOException e) {
            if (!inputClosed.getAndSet(true)) {
                listener.onError(this, e);
            }
            closeSocket();
        }
    }

    private void deliver(int opcode, byte[] payload, boolean last) {
        if (opcode == 0x1) {
            listener.onText(this, new String(payload, StandardCharsets.UTF_8), last);
        } else {
            listener.onBinary(this, ByteBuffer.wrap(payload), last);
        }
    }

    private record Frame(int opcode, boolean fin, byte[] payload) {
    }

    private Frame readFrame() throws IOException {
        int b0 = in.read();
        if (b0 < 0) {
            return null;
        }
        boolean fin = (b0 & 0x80) != 0;
        int opcode = b0 & 0x0F;
        int b1 = readByteStrict();
        boolean masked = (b1 & 0x80) != 0;
        long len = b1 & 0x7F;
        if (len == 126) {
            len = (readByteStrict() << 8) | readByteStrict();
        } else if (len == 127) {
            len = 0;
            for (int i = 0; i < 8; i++) {
                len = (len << 8) | readByteStrict();
            }
        }
        byte[] maskKey = null;
        if (masked) {
            maskKey = new byte[4];
            readFully(maskKey);
        }
        if (len > Integer.MAX_VALUE - 16) {
            throw new IOException("WebSocket frame too large: " + len);
        }
        byte[] payload = new byte[(int) len];
        readFully(payload);
        if (maskKey != null) {
            for (int i = 0; i < payload.length; i++) {
                payload[i] ^= maskKey[i % 4];
            }
        }
        return new Frame(opcode, fin, payload);
    }

    private int readByteStrict() throws IOException {
        int v = in.read();
        if (v < 0) {
            throw new IOException("unexpected end of stream");
        }
        return v;
    }

    private void readFully(byte[] dest) throws IOException {
        int off = 0;
        while (off < dest.length) {
            int n = in.read(dest, off, dest.length - off);
            if (n < 0) {
                throw new IOException("unexpected end of stream");
            }
            off += n;
        }
    }

    private CompletableFuture<WebSocket> writeFrame(int opcode, byte[] payload, boolean fin) {
        synchronized (writeLock) {
            try {
                out.write((fin ? 0x80 : 0x00) | opcode);
                int len = payload.length;
                if (len < 126) {
                    out.write(len);
                } else if (len <= 0xFFFF) {
                    out.write(126);
                    out.write((len >> 8) & 0xFF);
                    out.write(len & 0xFF);
                } else {
                    out.write(127);
                    for (int shift = 56; shift >= 0; shift -= 8) {
                        out.write((int) ((len >>> shift) & 0xFF));
                    }
                }
                out.write(payload);
                out.flush();
            } catch (IOException e) {
                return CompletableFuture.failedFuture(e);
            }
        }
        return CompletableFuture.completedFuture(this);
    }

    private static byte[] bytes(ByteBuffer buffer) {
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        return bytes;
    }

    @Override
    public CompletableFuture<WebSocket> sendText(CharSequence data, boolean last) {
        return writeFrame(0x1, data.toString().getBytes(StandardCharsets.UTF_8), last);
    }

    @Override
    public CompletableFuture<WebSocket> sendBinary(ByteBuffer data, boolean last) {
        return writeFrame(0x2, bytes(data), last);
    }

    @Override
    public CompletableFuture<WebSocket> sendPing(ByteBuffer message) {
        return writeFrame(0x9, bytes(message), true);
    }

    @Override
    public CompletableFuture<WebSocket> sendPong(ByteBuffer message) {
        return writeFrame(0xA, bytes(message), true);
    }

    @Override
    public CompletableFuture<WebSocket> sendClose(int statusCode, String reason) {
        if (outputClosed.getAndSet(true)) {
            return CompletableFuture.completedFuture(this);
        }
        byte[] reasonBytes = reason.getBytes(StandardCharsets.UTF_8);
        byte[] payload = new byte[2 + reasonBytes.length];
        payload[0] = (byte) ((statusCode >> 8) & 0xFF);
        payload[1] = (byte) (statusCode & 0xFF);
        System.arraycopy(reasonBytes, 0, payload, 2, reasonBytes.length);
        CompletableFuture<WebSocket> future = writeFrame(0x8, payload, true);
        future.whenComplete((ws, err) -> closeSocket());
        return future;
    }

    private void closeSocket() {
        try {
            socket.close();
        } catch (IOException ignored) {
            // nothing more to do
        }
    }

    @Override
    public void request(long n) {
        // This implementation always reads eagerly in its dedicated reader thread; demand signals
        // from the listener are therefore a no-op.
    }

    @Override
    public String getSubprotocol() {
        return "";
    }

    @Override
    public boolean isOutputClosed() {
        return outputClosed.get();
    }

    @Override
    public boolean isInputClosed() {
        return inputClosed.get();
    }

    @Override
    public void abort() {
        inputClosed.set(true);
        outputClosed.set(true);
        closeSocket();
    }
}
