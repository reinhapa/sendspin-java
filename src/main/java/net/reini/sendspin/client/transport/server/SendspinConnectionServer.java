package net.reini.sendspin.client.transport.server;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.http.WebSocket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * A minimal, dependency-free WebSocket <em>server</em> (plain {@code ws://} only) that accepts
 * incoming TCP connections, performs the RFC 6455 HTTP Upgrade handshake, and hands each accepted
 * connection off as a {@link RawServerWebSocket} to a per-connection {@link WebSocket.Listener}
 * supplied by the caller.
 *
 * <p>Used for Sendspin <a href="https://github.com/Sendspin/spec/blob/main/connection.md">
 * server-initiated connections</a>: the Sendspin <em>client</em> (this application) listens on a
 * TCP port (recommended {@code 8928}) and the remote Sendspin <em>server</em> dials in.
 *
 * <p>Per the spec, an upgrade request carrying an {@code Origin} header MUST be rejected, and only
 * requests to the configured path are accepted; anything else gets a plain HTTP error response and
 * the connection is closed.
 */
public final class SendspinConnectionServer implements AutoCloseable {

    private static final String WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    private final ServerSocket serverSocket;
    private final String path;
    private final Supplier<WebSocket.Listener> listenerFactory;
    private final Thread acceptThread;
    private volatile boolean stopped;

    /**
     * @param port the TCP port to listen on (recommended {@code 8928})
     * @param path the WebSocket endpoint path that upgrade requests must target (e.g. {@code
     *     /sendspin})
     * @param listenerFactory supplies a fresh {@link WebSocket.Listener} for each accepted
     *     connection (typically {@code SendspinClient::newListener} on a newly constructed client)
     */
    public SendspinConnectionServer(int port, String path, Supplier<WebSocket.Listener> listenerFactory)
            throws IOException {
        this.serverSocket = new ServerSocket(port);
        this.path = path;
        this.listenerFactory = listenerFactory;
        this.acceptThread = new Thread(this::acceptLoop, "sendspin-connection-server");
        this.acceptThread.setDaemon(true);
    }

    public int port() {
        return serverSocket.getLocalPort();
    }

    public void start() {
        acceptThread.start();
    }

    private void acceptLoop() {
        while (!stopped) {
            try {
                Socket socket = serverSocket.accept();
                Thread handler = new Thread(() -> handleConnection(socket), "sendspin-ws-upgrade");
                handler.setDaemon(true);
                handler.start();
            } catch (IOException e) {
                if (!stopped) {
                    System.err.println("sendspin connection server accept failed: " + e.getMessage());
                }
            }
        }
    }

    private void handleConnection(Socket socket) {
        try {
            socket.setTcpNoDelay(true);
            BufferedReader reader =
                    new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.ISO_8859_1));
            String requestLine = reader.readLine();
            if (requestLine == null) {
                socket.close();
                return;
            }
            Map<String, String> headers = readHeaders(reader);
            String requestPath = requestPath(requestLine);

            if (headers.containsKey("origin")) {
                respondError(socket, 400, "Bad Request: Origin header not allowed");
                return;
            }
            if (requestPath == null || !requestPath.equals(path)) {
                respondError(socket, 404, "Not Found");
                return;
            }
            if (!"websocket".equalsIgnoreCase(headers.get("upgrade"))
                    || !containsToken(headers.get("connection"), "upgrade")
                    || !"13".equals(headers.get("sec-websocket-version"))) {
                respondError(socket, 400, "Bad Request: not a WebSocket upgrade");
                return;
            }
            String key = headers.get("sec-websocket-key");
            if (key == null) {
                respondError(socket, 400, "Bad Request: missing Sec-WebSocket-Key");
                return;
            }

            String accept = acceptKey(key);
            OutputStream out = socket.getOutputStream();
            String response = "HTTP/1.1 101 Switching Protocols\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
            out.write(response.getBytes(StandardCharsets.ISO_8859_1));
            out.flush();

            WebSocket.Listener listener = listenerFactory.get();
            RawServerWebSocket ws = new RawServerWebSocket(socket, listener);
            ws.start();
        } catch (IOException e) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // nothing more to do
            }
        }
    }

    private static Map<String, String> readHeaders(BufferedReader reader) throws IOException {
        Map<String, String> headers = new LinkedHashMap<>();
        String line;
        while ((line = reader.readLine()) != null && !line.isEmpty()) {
            int colon = line.indexOf(':');
            if (colon > 0) {
                headers.put(line.substring(0, colon).trim().toLowerCase(java.util.Locale.ROOT),
                        line.substring(colon + 1).trim());
            }
        }
        return headers;
    }

    private static String requestPath(String requestLine) {
        String[] parts = requestLine.split(" ");
        if (parts.length < 2 || !"GET".equalsIgnoreCase(parts[0])) {
            return null;
        }
        String target = parts[1];
        int query = target.indexOf('?');
        return query >= 0 ? target.substring(0, query) : target;
    }

    private static boolean containsToken(String headerValue, String token) {
        if (headerValue == null) {
            return false;
        }
        for (String part : headerValue.split(",")) {
            if (part.trim().equalsIgnoreCase(token)) {
                return true;
            }
        }
        return false;
    }

    private static String acceptKey(String key) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest((key + WEBSOCKET_GUID).getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 not available", e);
        }
    }

    private static void respondError(Socket socket, int statusCode, String message) throws IOException {
        try {
            String response = "HTTP/1.1 " + statusCode + " " + message + "\r\n"
                    + "Connection: close\r\n\r\n";
            socket.getOutputStream().write(response.getBytes(StandardCharsets.ISO_8859_1));
            socket.getOutputStream().flush();
        } finally {
            socket.close();
        }
    }

    @Override
    public void close() throws IOException {
        stopped = true;
        serverSocket.close();
    }
}
