package net.reini.sendspin.client.transport.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * End-to-end test of {@link SendspinConnectionServer}/{@link RawServerWebSocket} using the real
 * JDK {@link java.net.http.HttpClient} WebSocket client to connect in, exactly as a real Sendspin
 * server would when initiating a connection to this client.
 */
class SendspinConnectionServerTest {

    @Test
    void acceptsUpgradeAndExchangesTextAndBinaryFrames() throws Exception {
        CompletableFuture<String> received = new CompletableFuture<>();
        SendspinConnectionServer server = new SendspinConnectionServer(0, "/sendspin", () -> new WebSocket.Listener() {
            private final StringBuilder textBuffer = new StringBuilder();

            @Override
            public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
                textBuffer.append(data);
                webSocket.request(1);
                if (last) {
                    received.complete(textBuffer.toString());
                    webSocket.sendBinary(ByteBuffer.wrap(new byte[] {1, 2, 3}), true);
                }
                return null;
            }
        });
        try {
            server.start();
            int port = server.port();

            CompletableFuture<ByteBuffer> binaryReceived = new CompletableFuture<>();
            HttpClient httpClient = HttpClient.newHttpClient();
            WebSocket client = httpClient.newWebSocketBuilder()
                    .buildAsync(URI.create("ws://localhost:" + port + "/sendspin"), new WebSocket.Listener() {
                        private ByteBuffer accumulated = ByteBuffer.allocate(0);

                        @Override
                        public CompletionStage<?> onBinary(WebSocket webSocket, ByteBuffer data, boolean last) {
                            byte[] combined = new byte[accumulated.remaining() + data.remaining()];
                            accumulated.get(combined, 0, accumulated.remaining());
                            data.get(combined, accumulated.remaining(), data.remaining());
                            accumulated = ByteBuffer.wrap(combined);
                            webSocket.request(1);
                            if (last) {
                                binaryReceived.complete(accumulated);
                            }
                            return null;
                        }
                    })
                    .get(5, TimeUnit.SECONDS);

            client.sendText("hello server", true).get(5, TimeUnit.SECONDS);

            assertEquals("hello server", received.get(5, TimeUnit.SECONDS));
            ByteBuffer binary = binaryReceived.get(5, TimeUnit.SECONDS);
            assertTrue(binary.remaining() == 3 && binary.get(0) == 1 && binary.get(1) == 2 && binary.get(2) == 3);

            client.sendClose(WebSocket.NORMAL_CLOSURE, "done").get(5, TimeUnit.SECONDS);
        } finally {
            server.close();
        }
    }

    @Test
    void rejectsUpgradeRequestCarryingOriginHeader() throws Exception {
        SendspinConnectionServer server =
                new SendspinConnectionServer(0, "/sendspin", () -> new WebSocket.Listener() {
                });
        try {
            server.start();
            int port = server.port();
            try (java.net.Socket socket = new java.net.Socket("localhost", port)) {
                String request = "GET /sendspin HTTP/1.1\r\n"
                        + "Host: localhost\r\n"
                        + "Upgrade: websocket\r\n"
                        + "Connection: Upgrade\r\n"
                        + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                        + "Sec-WebSocket-Version: 13\r\n"
                        + "Origin: http://evil.example\r\n\r\n";
                socket.getOutputStream().write(request.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                socket.setSoTimeout((int) Duration.ofSeconds(5).toMillis());
                byte[] buf = new byte[1024];
                int n = socket.getInputStream().read(buf);
                String response = new String(buf, 0, n, java.nio.charset.StandardCharsets.UTF_8);
                assertTrue(response.startsWith("HTTP/1.1 400"), "expected 400 response, got: " + response);
            }
        } finally {
            server.close();
        }
    }
}
