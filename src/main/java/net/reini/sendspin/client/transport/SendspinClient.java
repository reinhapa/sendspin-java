package net.reini.sendspin.client.transport;

import net.reini.sendspin.client.audio.AudioPlayer;
import net.reini.sendspin.client.identity.ClientIdentity;
import net.reini.sendspin.client.json.Json;
import net.reini.sendspin.client.noise.CipherSuite;
import net.reini.sendspin.client.noise.HandshakeResult;
import net.reini.sendspin.client.noise.Psk;
import net.reini.sendspin.client.noise.ResponderHandshake;
import net.reini.sendspin.client.noise.X25519;
import net.reini.sendspin.client.protocol.BinaryType;
import net.reini.sendspin.client.protocol.PlayerState;
import net.reini.sendspin.client.time.ClockTimeFilter;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A minimal, pure-JDK Sendspin {@code player@v1} client.
 *
 * <p>Connects to a server over a plain {@code ws://} WebSocket (via {@link java.net.http.HttpClient}),
 * performs the cleartext handshake followed by a Noise {@code KKpsk2} handshake (using the client's
 * persistent Curve25519 identity and, absent a stored pairing record, the well-known Sentinel PSK for
 * unpaired access), then exchanges encrypted control messages and renders incoming PCM audio chunks
 * through {@link AudioPlayer}.
 *
 * <p>Known limitations: only the {@code pcm} codec is advertised/decoded (the only codec every server
 * MUST support at 16-bit), and only the {@code pairing_psk}/Sentinel unpaired-access path is supported
 * (no PAKE-based pairing flows, artwork/visualizer/controller/metadata/source roles).
 */
public final class SendspinClient implements AutoCloseable {

    private static final int NOISE_VERSION = 1;
    private static final String CLIENT_NAME = "sendspin-java";

    private final URI uri;
    private final ClientIdentity identity;
    private final CipherSuite suite;
    private final AudioPlayer audioPlayer = new AudioPlayer();
    private final ClockTimeFilter timeFilter = new ClockTimeFilter();
    private final PlayerState playerState = new PlayerState();
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "sendspin-scheduler");
        t.setDaemon(true);
        return t;
    });
    private final AtomicBoolean closed = new AtomicBoolean();

    private volatile WebSocket webSocket;
    private volatile PublicKey serverStaticKey;
    private volatile byte[] clientInitBytes;
    private volatile byte[] serverInitBytes;
    private volatile ResponderHandshake handshake;
    private volatile HandshakeResult handshakeResult;
    private volatile boolean initialStateSent;

    private final ByteArrayOutputStream textBuffer = new ByteArrayOutputStream();
    private final ByteArrayOutputStream binaryBuffer = new ByteArrayOutputStream();
    private int fragmentedOrigType = -1;
    private ByteArrayOutputStream fragmentBuffer;

    public SendspinClient(URI uri, ClientIdentity identity, CipherSuite suite) {
        this.uri = uri;
        this.identity = identity;
        this.suite = suite;
    }

    public CompletableFuture<Void> connect() {
        HttpClient httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
        return httpClient.newWebSocketBuilder()
                .buildAsync(uri, new Listener())
                .thenAccept(ws -> {
                    this.webSocket = ws;
                    sendClientInit();
                });
    }

    private void sendClientInit() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("client_id", identity.clientId());
        payload.put("version", NOISE_VERSION);
        payload.put("suite", suite.wireName());
        String json = envelope("client/init", payload);
        clientInitBytes = json.getBytes(StandardCharsets.UTF_8);
        webSocket.sendText(json, true);
    }

    // ---------------------------------------------------------------- cleartext handshake handling

    private void onCleartextMessage(Map<String, Object> message) {
        String type = String.valueOf(message.get("type"));
        @SuppressWarnings("unchecked")
        Map<String, Object> payload = (Map<String, Object>) message.getOrDefault("payload", Map.of());
        switch (type) {
            case "server/init" -> handleServerInit(payload);
            case "noise/handshake" -> handleNoiseHandshake(payload);
            case "server/error" -> {
                System.err.println("server/error: " + payload.get("reason"));
                close();
            }
            default -> System.err.println("ignoring unexpected cleartext message: " + type);
        }
    }

    private void handleServerInit(Map<String, Object> payload) {
        // Re-serialize exactly as received is not available here; reconstruct canonical bytes instead.
        // We captured the raw text in the listener before parsing (see Listener#onText).
        String serverId = String.valueOf(payload.get("server_id"));
        serverStaticKey = X25519.decodePublicKey(Base64.getUrlDecoder().decode(serverId));
    }

    private void handleNoiseHandshake(Map<String, Object> payload) {
        byte[] data = Base64.getUrlDecoder().decode(String.valueOf(payload.get("data")));
        if (handshake == null) {
            byte[] prologue = concat(clientInitBytes, serverInitBytes);
            handshake = new ResponderHandshake(suite, prologue, identity.keyPair(), serverStaticKey);
            handshake.readMessage1(data, this::lookupPsk);
            byte[] message2 = handshake.writeMessage2("{}".getBytes(StandardCharsets.UTF_8));
            Map<String, Object> noisePayload = Map.of("data",
                    Base64.getUrlEncoder().withoutPadding().encodeToString(message2));
            webSocket.sendText(envelope("noise/handshake", noisePayload), true);
            handshakeResult = handshake.split();
        }
    }

    private byte[] lookupPsk(String pskId, String pskCategory) {
        if ("sn".equals(pskCategory) && Psk.SENTINEL_ID.equals(pskId)) {
            return Psk.SENTINEL;
        }
        // No persisted pairing records in this minimal implementation; fall back to the Sentinel PSK,
        // which lets the server admit an unpaired, playback-only session if it allows unpaired access.
        return Psk.SENTINEL_ID.equals(pskId) ? Psk.SENTINEL : null;
    }

    // ---------------------------------------------------------------- encrypted transport handling

    private void onTransportMessage(byte[] plaintext) {
        if (plaintext.length == 0) {
            throw new IllegalStateException("empty transport plaintext");
        }
        int msgType = plaintext[0] & 0xFF;
        if (msgType == BinaryType.FRAGMENT) {
            handleFragment(plaintext);
            return;
        }
        if (msgType == BinaryType.JSON) {
            handleEncryptedJson(plaintext);
        } else if (msgType == BinaryType.PLAYER_AUDIO) {
            handlePlayerAudio(plaintext);
        }
        // Other binary types (artwork, source, visualizer, application-specific) are ignored by this
        // minimal player-only implementation, per the "ignore unknown/inactive binary types" rule.
    }

    private void handleFragment(byte[] message) {
        if (message.length < 2) {
            throw new IllegalStateException("malformed fragment header");
        }
        int flags = message[1] & 0xFF;
        boolean first = (flags & 0b10) != 0;
        boolean last = (flags & 0b01) != 0;
        int dataStart;
        if (first) {
            if (message.length < 3) {
                throw new IllegalStateException("malformed first fragment");
            }
            fragmentedOrigType = message[2] & 0xFF;
            fragmentBuffer = new ByteArrayOutputStream();
            dataStart = 3;
        } else {
            if (fragmentBuffer == null) {
                throw new IllegalStateException("fragment continuation without a prior start");
            }
            dataStart = 2;
        }
        fragmentBuffer.write(message, dataStart, message.length - dataStart);
        if (last) {
            byte[] reassembled = fragmentBuffer.toByteArray();
            byte[] full = new byte[1 + reassembled.length];
            full[0] = (byte) fragmentedOrigType;
            System.arraycopy(reassembled, 0, full, 1, reassembled.length);
            fragmentBuffer = null;
            fragmentedOrigType = -1;
            onTransportMessage(full);
        }
    }

    private void handleEncryptedJson(byte[] message) {
        String json = new String(message, 1, message.length - 1, StandardCharsets.UTF_8);
        Map<String, Object> envelope = Json.parseObject(json);
        String type = String.valueOf(envelope.get("type"));
        @SuppressWarnings("unchecked")
        Map<String, Object> payload = (Map<String, Object>) envelope.getOrDefault("payload", Map.of());
        switch (type) {
            case "server/hello" -> sendClientHello();
            case "server/activate" -> handleServerActivate(payload);
            case "server/time" -> handleServerTime(payload);
            case "stream/start" -> handleStreamStart(payload);
            case "stream/clear" -> audioPlayer.clear();
            case "stream/end" -> audioPlayer.clear();
            case "server/command" -> handleServerCommand(payload);
            case "group/update" -> { /* no-op: not needed for basic playback */ }
            case "server/unpair" -> { /* no pairing record is ever stored, so this is a no-op */ }
            case "server/error" -> {
                System.err.println("server/error: " + payload.get("reason"));
                close();
            }
            default -> { /* unknown types are ignored per protocol rules */ }
        }
    }

    private void sendClientHello() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("name", CLIENT_NAME);
        payload.put("supported_roles", List.of("player@v1"));
        Map<String, Object> support = new LinkedHashMap<>();
        Map<String, Object> format = new LinkedHashMap<>();
        format.put("codec", "pcm");
        format.put("channels", 2);
        format.put("sample_rate", 48000);
        format.put("bit_depth", 16);
        support.put("supported_formats", List.of(format));
        support.put("buffer_capacity", 1_048_576);
        payload.put("player@v1_support", support);
        Map<String, Object> pairMethods = new LinkedHashMap<>();
        pairMethods.put("pairing_psk", Map.of());
        payload.put("supported_pair_methods", pairMethods);
        payload.put("unpaired_access", Map.of("enabled", true));
        sendEncryptedJson("client/hello", payload);
    }

    private void handleServerActivate(Map<String, Object> payload) {
        // `activities`/`active_roles` negotiation beyond player@v1 is out of scope for this minimal client.
        startTimeSyncLoop();
    }

    private void startTimeSyncLoop() {
        scheduler.scheduleWithFixedDelay(this::sendTimeBurst, 0, 10, TimeUnit.SECONDS);
    }

    private void sendTimeBurst() {
        for (int i = 0; i < 8 && !closed.get(); i++) {
            long clientTransmitted = System.nanoTime() / 1000;
            Map<String, Object> payload = Map.of("client_transmitted", clientTransmitted);
            // Measurement completion happens asynchronously in handleServerTime(); here we just send.
            sendEncryptedJson("client/time", payload);
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        maybeSendInitialState();
    }

    private void handleServerTime(Map<String, Object> payload) {
        long clientTransmitted = ((Number) payload.get("client_transmitted")).longValue();
        long serverReceived = ((Number) payload.get("server_received")).longValue();
        long serverTransmitted = ((Number) payload.get("server_transmitted")).longValue();
        long clientReceived = System.nanoTime() / 1000;
        ClockTimeFilter.Measurement measurement =
                ClockTimeFilter.measure(clientTransmitted, serverReceived, serverTransmitted, clientReceived);
        timeFilter.update(measurement);
        maybeSendInitialState();
    }

    private void maybeSendInitialState() {
        if (!initialStateSent && timeFilter.count() >= 1) {
            initialStateSent = true;
            sendClientState();
        }
    }

    private void sendClientState() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("available", true);
        payload.put("player", playerState.toJson());
        sendEncryptedJson("client/state", payload);
    }

    private void handleStreamStart(Map<String, Object> payload) {
        @SuppressWarnings("unchecked")
        Map<String, Object> player = (Map<String, Object>) payload.get("player");
        if (player == null) {
            return;
        }
        int sampleRate = ((Number) player.get("sample_rate")).intValue();
        int channels = ((Number) player.get("channels")).intValue();
        int bitDepth = ((Number) player.get("bit_depth")).intValue();
        audioPlayer.setFormat(sampleRate, channels, bitDepth);
    }

    private void handlePlayerAudio(byte[] message) {
        if (message.length < 13) {
            throw new IllegalStateException("player audio chunk shorter than 13 bytes");
        }
        ByteBuffer buffer = ByteBuffer.wrap(message, 1, 12).order(ByteOrder.BIG_ENDIAN);
        long serverTimestampUs = buffer.getLong();
        // send_ahead (next 4 bytes) only measures arrival delay; it does not affect scheduling.
        byte[] pcm = new byte[message.length - 13];
        System.arraycopy(message, 13, pcm, 0, pcm.length);

        long clientTimeUs = timeFilter.computeClientTime(serverTimestampUs)
                - (long) playerState.outputDelayMs() * 1000;
        long nowClientUs = System.nanoTime() / 1000;
        long deltaUs = clientTimeUs - nowClientUs;
        long playAtNanoTime = System.nanoTime() + deltaUs * 1000;
        audioPlayer.enqueue(playAtNanoTime, pcm);
    }

    private void handleServerCommand(Map<String, Object> payload) {
        @SuppressWarnings("unchecked")
        Map<String, Object> player = (Map<String, Object>) payload.get("player");
        if (player == null) {
            return;
        }
        String command = String.valueOf(player.get("command"));
        switch (command) {
            case "volume" -> playerState.setVolume(((Number) player.get("volume")).intValue());
            case "mute" -> playerState.setMuted(Boolean.TRUE.equals(player.get("muted")));
            case "set_output_delay" -> playerState.setOutputDelayMs(((Number) player.get("output_delay_ms")).intValue());
            default -> { /* set_multichannel_group not supported by this minimal client */ }
        }
        audioPlayer.setVolume(playerState.volume());
        audioPlayer.setMuted(playerState.muted());
        sendClientState();
    }

    // ---------------------------------------------------------------- sending helpers

    private void sendEncryptedJson(String type, Map<String, Object> payload) {
        if (handshakeResult == null) {
            return;
        }
        String json = envelope(type, payload);
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        byte[] plaintext = new byte[1 + body.length];
        plaintext[0] = (byte) BinaryType.JSON;
        System.arraycopy(body, 0, plaintext, 1, body.length);
        byte[] ciphertext = handshakeResult.encrypt(plaintext);
        webSocket.sendBinary(ByteBuffer.wrap(ciphertext), true);
    }

    private static String envelope(String type, Map<String, Object> payload) {
        Map<String, Object> message = new LinkedHashMap<>();
        message.put("type", type);
        message.put("payload", payload);
        return Json.write(message);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            scheduler.shutdownNow();
            audioPlayer.close();
            if (webSocket != null) {
                webSocket.sendClose(WebSocket.NORMAL_CLOSURE, "client/goodbye");
            }
        }
    }

    private final class Listener implements WebSocket.Listener {

        @Override
        public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
            textBuffer.writeBytes(data.toString().getBytes(StandardCharsets.UTF_8));
            webSocket.request(1);
            if (!last) {
                return null;
            }
            byte[] raw = textBuffer.toByteArray();
            textBuffer.reset();
            String json = new String(raw, StandardCharsets.UTF_8);
            Map<String, Object> message = Json.parseObject(json);
            String type = String.valueOf(message.get("type"));
            if ("server/init".equals(type)) {
                serverInitBytes = raw;
            }
            onCleartextMessage(message);
            return null;
        }

        @Override
        public CompletionStage<?> onBinary(WebSocket webSocket, ByteBuffer data, boolean last) {
            byte[] chunk = new byte[data.remaining()];
            data.get(chunk);
            binaryBuffer.writeBytes(chunk);
            webSocket.request(1);
            if (!last) {
                return null;
            }
            byte[] raw = binaryBuffer.toByteArray();
            binaryBuffer.reset();
            byte[] plaintext = handshakeResult.decrypt(raw);
            onTransportMessage(plaintext);
            return null;
        }

        @Override
        public CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
            close();
            return null;
        }

        @Override
        public void onError(WebSocket webSocket, Throwable error) {
            error.printStackTrace();
            close();
        }
    }
}
