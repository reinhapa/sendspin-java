package net.reini.sendspin.client.transport;

import net.reini.sendspin.client.audio.AudioPlayer;
import net.reini.sendspin.client.audio.codec.FlacChunkDecoder;
import net.reini.sendspin.client.audio.codec.OpusChunkDecoder;
import net.reini.sendspin.client.identity.ClientIdentity;
import net.reini.sendspin.client.json.Json;
import net.reini.sendspin.client.noise.CipherSuite;
import net.reini.sendspin.client.noise.HandshakeResult;
import net.reini.sendspin.client.noise.Psk;
import net.reini.sendspin.client.noise.ResponderHandshake;
import net.reini.sendspin.client.noise.X25519;
import net.reini.sendspin.client.pairing.Cpace;
import net.reini.sendspin.client.pairing.PairingCode;
import net.reini.sendspin.client.pairing.PairingStore;
import net.reini.sendspin.client.pairing.PairingToken;
import net.reini.sendspin.client.pairing.PairingWindow;
import net.reini.sendspin.client.pairing.PairingWrap;
import net.reini.sendspin.client.protocol.ArtworkState;
import net.reini.sendspin.client.protocol.BinaryType;
import net.reini.sendspin.client.protocol.MetadataState;
import net.reini.sendspin.client.protocol.PlayerState;
import net.reini.sendspin.client.time.ClockTimeFilter;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A minimal, pure-JDK Sendspin {@code player@v1} client, also implementing the {@code metadata@v1}
 * and {@code artwork@v1} roles.
 *
 * <p>Connects to a server over a plain {@code ws://} WebSocket (via {@link java.net.http.HttpClient}),
 * performs the cleartext handshake followed by a Noise {@code KKpsk2} handshake (using the client's
 * persistent Curve25519 identity and, absent a stored pairing record, the well-known Sentinel PSK for
 * unpaired access), then exchanges encrypted control messages and renders incoming PCM audio chunks
 * through {@link AudioPlayer}.
 *
 * <p>Supports the mandatory pairing PSK flow (when constructed with a {@link PairingStore}):
 * {@code server/activate} with {@code pairing.method == 'pairing_psk'} triggers
 * {@code client/pair-init}/{@code client/pair-finalize}, and the delivered long-term PSK is persisted
 * on {@code server/pair-finalize} for use (category {@code 'lt'}) in future handshakes.
 *
 * <p>Advertises and decodes the {@code pcm}, {@code flac} and {@code opus} codecs (the two former
 * every server MUST support, the latter is optional), using the pure-Java jFLAC and Concentus
 * libraries for FLAC and Opus decoding respectively, so no native codec libraries are required.
 *
 * <p>Known limitations: visualizer/controller/source roles, and the in-band re-handshake that
 * promotes a pairing-PSK or code-based pairing connection to the new long-term PSK without
 * reconnecting, are not implemented. The {@code metadata@v1} and {@code artwork@v1} roles are
 * implemented (current/scheduled {@code server/state} metadata handling and the artwork
 * announce/part/cancel binary transfer, both per the roles' spec) but are not tracked against
 * {@code active_roles} removal, since this client does not negotiate {@code active_roles} beyond
 * {@code player@v1}. The artwork role only requests a single channel (album art); it does not
 * display the received images, only logs their arrival.
 */
public final class SendspinClient implements AutoCloseable {

    private static final int NOISE_VERSION = 1;
    private static final byte[] SERVER_AD = "server".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CLIENT_AD = "client".getBytes(StandardCharsets.US_ASCII);

    private final URI uri;
    private final ClientIdentity identity;
    private final CipherSuite suite;
    private final PairingStore pairingStore;
    private final String clientName;
    private final AudioPlayer audioPlayer;
    private final ClockTimeFilter timeFilter = new ClockTimeFilter();
    private final PlayerState playerState = new PlayerState();
    private final MetadataState metadataState = new MetadataState();
    private final ArtworkState artworkState = new ArtworkState();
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
    private volatile boolean timeSyncStarted;
    private volatile String serverId;
    private volatile int pairingIndex;
    private volatile byte[] pendingLongTermPsk;
    private volatile java.util.function.BooleanSupplier admissionGate;
    private volatile boolean activateHandled;
    private final PairingWindow pairingWindow = new PairingWindow();
    private volatile PendingPairing pendingPairing;
    private volatile CodeAttempt codeAttempt;
    private volatile ScheduledFuture<?> pendingMetadataTask;
    private volatile String playerCodec = "pcm";
    private volatile FlacChunkDecoder flacDecoder;
    private volatile OpusChunkDecoder opusDecoder;
    private volatile StateListener stateListener;

    private final ByteArrayOutputStream textBuffer = new ByteArrayOutputStream();
    private final ByteArrayOutputStream binaryBuffer = new ByteArrayOutputStream();
    private int fragmentedOrigType = -1;
    private ByteArrayOutputStream fragmentBuffer;

    public SendspinClient(URI uri, ClientIdentity identity, CipherSuite suite) {
        this(uri, identity, suite, null);
    }

    public SendspinClient(URI uri, ClientIdentity identity, CipherSuite suite, PairingStore pairingStore) {
        this(uri, identity, suite, pairingStore, null);
    }

    public SendspinClient(URI uri, ClientIdentity identity, CipherSuite suite, PairingStore pairingStore,
            String clientName) {
        this(uri, identity, suite, pairingStore, clientName, null);
    }

    public SendspinClient(URI uri, ClientIdentity identity, CipherSuite suite, PairingStore pairingStore,
            String clientName, javax.sound.sampled.Mixer.Info audioOutputDevice) {
        this.uri = uri;
        this.identity = identity;
        this.suite = suite;
        this.pairingStore = pairingStore;
        this.clientName = clientName != null && !clientName.isBlank() ? clientName : defaultClientName();
        this.audioPlayer = new AudioPlayer(audioOutputDevice);
        if (pairingStore != null) {
            pairingStore.audioOutputVolume().ifPresent(volume -> {
                playerState.setVolume(volume);
                audioPlayer.setVolume(volume);
            });
        }
    }

    private static String defaultClientName() {
        return String.format("sendspin-java-%06d", new java.security.SecureRandom().nextInt(1_000_000));
    }

    public CompletableFuture<Void> connect() {
        HttpClient httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
        return httpClient.newWebSocketBuilder()
                .buildAsync(uri, new Listener())
                .thenAccept(this::begin);
    }

    /**
     * Returns a fresh {@link WebSocket.Listener} implementing this client's protocol handling, for
     * use by a server-initiated transport (an already-accepted incoming WebSocket) that drives the
     * listener callbacks itself instead of going through {@link #connect()}.
     */
    public WebSocket.Listener newListener() {
        return new Listener();
    }

    /**
     * Installs a simplified admission gate for server-initiated connections, consulted once when
     * the first {@code server/activate} is received: when it returns {@code false}, this client
     * sends {@code client/goodbye} with reason {@code 'concurrent_attempt'} and closes, instead of
     * the full activities-based ranking/arbitration described by the spec's "Multiple servers
     * (server-initiated)" section (not implemented by this minimal client).
     */
    public void setAdmissionGate(java.util.function.BooleanSupplier admissionGate) {
        this.admissionGate = admissionGate;
    }

    /**
     * Registers a {@link StateListener} notified of {@code metadata@v1}/{@code artwork@v1} state
     * changes and {@code player@v1} volume/mute changes, for use by an optional UI (such as the
     * bundled Swing GUI). At most one listener is supported; a later call replaces the previous one.
     */
    public void setStateListener(StateListener stateListener) {
        this.stateListener = stateListener;
    }

    /** Current player volume (0-100), as last applied locally or via {@code server/command}. */
    public int volume() {
        return playerState.volume();
    }

    /** Current player mute state, as last applied locally or via {@code server/command}. */
    public boolean muted() {
        return playerState.muted();
    }

    /**
     * Locally sets the player's output volume (0-100, clamped), applies it to the audio output,
     * persists it (if a {@link PairingStore} is configured) and reports the new state to the
     * server via {@code client/state}, mirroring a deliberate operator gesture (e.g. a GUI slider).
     */
    public void setVolume(int volume) {
        playerState.setVolume(volume);
        audioPlayer.setVolume(playerState.volume());
        if (pairingStore != null) {
            pairingStore.setAudioOutputVolume(playerState.volume());
        }
        sendClientState();
        notifyPlayerStateChanged();
    }

    /**
     * Locally sets the player's mute state, applies it to the audio output and reports the new
     * state to the server via {@code client/state}, mirroring a deliberate operator gesture.
     */
    public void setMuted(boolean muted) {
        playerState.setMuted(muted);
        audioPlayer.setMuted(muted);
        sendClientState();
        notifyPlayerStateChanged();
    }

    private void notifyPlayerStateChanged() {
        StateListener listener = stateListener;
        if (listener != null) {
            listener.onPlayerStateChanged(playerState.volume(), playerState.muted());
        }
    }

    /**
     * Opens this client's {@link PairingWindow}, admitting a code-based ({@code static_pairing_code}
     * / {@code dynamic_pairing_code}) attempt that arrived while the window was closed. MUST be
     * called only in response to a deliberate operator gesture, per the pairing spec.
     */
    public void openPairingWindow() {
        pairingWindow.open();
        PendingPairing pending = pendingPairing;
        if (pending != null) {
            beginCodeAttempt(pending.method(), pending.format(), pending.pairingIndex());
        }
    }

    /**
     * Attaches this client to an already-open {@link WebSocket} (typically one accepted by an
     * incoming server-initiated connection) and starts the cleartext handshake by sending
     * {@code client/init}, exactly as {@link #connect()} does for an outbound connection.
     */
    public void begin(WebSocket webSocket) {
        this.webSocket = webSocket;
        sendClientInit();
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
        serverId = String.valueOf(payload.get("server_id"));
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
        if (pairingStore != null) {
            if ("pr".equals(pskCategory) && pairingStore.pairingPskId().equals(pskId)) {
                return pairingStore.pairingPsk();
            }
            if ("lt".equals(pskCategory)) {
                var record = pairingStore.findByPskId(pskId).orElse(null);
                if (record != null) {
                    if (!record.serverId().equals(serverId)) {
                        throw new IllegalStateException(
                                "long-term PSK psk_id matched a record for a different server_id");
                    }
                    return record.psk();
                }
            }
        }
        // No matching pairing/long-term record: fall back to the Sentinel PSK, which lets the server
        // admit an unpaired, playback-only session if it allows unpaired access.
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
        } else if (msgType >= BinaryType.ARTWORK_CHANNEL_BASE
                && msgType < BinaryType.ARTWORK_CHANNEL_BASE + ArtworkState.MAX_CHANNELS) {
            handleArtworkBinary(msgType - BinaryType.ARTWORK_CHANNEL_BASE, plaintext);
        }
        // Other binary types (source, visualizer, application-specific) are ignored by this minimal
        // implementation, per the "ignore unknown/inactive binary types" rule.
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
            case "stream/clear" -> handleStreamClear(payload);
            case "stream/end" -> handleStreamEnd(payload);
            case "server/command" -> handleServerCommand(payload);
            case "server/state" -> handleServerState(payload);
            case "group/update" -> { /* no-op: not needed for basic playback */ }
            case "server/pair-init" -> handleServerPairInit(payload);
            case "server/pair-auth" -> handleServerPairAuth(payload);
            case "server/pair-confirm" -> handleServerPairConfirm(payload);
            case "server/pair-finalize" -> handlePairFinalize();
            case "pair/abort" -> {
                System.err.println("pair/abort: " + payload.get("reason"));
                pendingLongTermPsk = null;
                pendingPairing = null;
                codeAttempt = null;
            }
            case "server/unpair" -> {
                if (pairingStore != null && serverId != null) {
                    pairingStore.removeRecord(serverId);
                }
            }
            case "server/error" -> {
                System.err.println("server/error: " + payload.get("reason"));
                close();
            }
            default -> { /* unknown types are ignored per protocol rules */ }
        }
    }

    private void sendClientHello() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("name", clientName);
        payload.put("supported_roles", List.of("player@v1", "metadata@v1", "artwork@v1"));
        Map<String, Object> support = new LinkedHashMap<>();
        Map<String, Object> pcmFormat = new LinkedHashMap<>();
        pcmFormat.put("codec", "pcm");
        pcmFormat.put("channels", 2);
        pcmFormat.put("sample_rate", 48000);
        pcmFormat.put("bit_depth", 16);
        Map<String, Object> flacFormat = new LinkedHashMap<>();
        flacFormat.put("codec", "flac");
        flacFormat.put("channels", 2);
        flacFormat.put("sample_rate", 48000);
        flacFormat.put("bit_depth", 16);
        Map<String, Object> opusFormat = new LinkedHashMap<>();
        opusFormat.put("codec", "opus");
        opusFormat.put("channels", 2);
        opusFormat.put("sample_rate", 48000);
        opusFormat.put("bit_depth", 16);
        support.put("supported_formats", List.of(pcmFormat, flacFormat, opusFormat));
        support.put("buffer_capacity", 1_048_576);
        payload.put("player@v1_support", support);
        Map<String, Object> pairMethods = new LinkedHashMap<>();
        pairMethods.put("pairing_psk", Map.of());
        if (pairingStore != null) {
            pairMethods.put("static_pairing_code", Map.of());
            Map<String, Object> dynamic = new LinkedHashMap<>();
            dynamic.put("out_channels", List.of("display"));
            dynamic.put("formats", List.of("digits"));
            pairMethods.put("dynamic_pairing_code", dynamic);
        }
        payload.put("supported_pair_methods", pairMethods);
        payload.put("unpaired_access", Map.of("enabled", true));
        sendEncryptedJson("client/hello", payload);
    }

    private void handleServerActivate(Map<String, Object> payload) {
        if (!activateHandled) {
            activateHandled = true;
            if (admissionGate != null && !admissionGate.getAsBoolean()) {
                sendEncryptedJson("client/goodbye", Map.of("reason", "concurrent_attempt"));
                close();
                return;
            }
        }
        // `active_roles` negotiation beyond player@v1 is out of scope for this minimal client.
        @SuppressWarnings("unchecked")
        List<Object> activities = (List<Object>) payload.getOrDefault("activities", List.of());
        if (activities.contains("pairing")) {
            handlePairingActivate(payload);
        }
        if (!timeSyncStarted) {
            timeSyncStarted = true;
            startTimeSyncLoop();
        }
    }

    private void handlePairingActivate(Map<String, Object> payload) {
        pairingIndex++;
        @SuppressWarnings("unchecked")
        Map<String, Object> pairing = (Map<String, Object>) payload.get("pairing");
        String method = pairing == null ? null : String.valueOf(pairing.get("method"));
        String format = pairing == null ? null : String.valueOf(pairing.get("format"));
        if ("pairing_psk".equals(method)) {
            if (pairingStore == null || handshake == null || !"pr".equals(handshake.pskCategory())) {
                sendEncryptedJson("pair/abort",
                        Map.of("pairing_index", pairingIndex, "reason", "method_not_supported"));
                return;
            }
            // Pairing PSK flow: client/pair-init immediately followed by client/pair-finalize, without
            // waiting for a server response (no PAKE round is used by this method).
            sendEncryptedJson("client/pair-init", Map.of("pairing_index", pairingIndex));
            pendingLongTermPsk = new byte[32];
            new SecureRandom().nextBytes(pendingLongTermPsk);
            String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(pendingLongTermPsk);
            sendEncryptedJson("client/pair-finalize", Map.of("long_term_psk", encoded));
            return;
        }
        if (("static_pairing_code".equals(method) || "dynamic_pairing_code".equals(method))
                && pairingStore != null && handshake != null && "sn".equals(handshake.pskCategory())) {
            pendingPairing = new PendingPairing(method, format, pairingIndex);
            if (!pairingWindow.isOpen()) {
                sendEncryptedJson("client/pair-pending", Map.of("pairing_index", pairingIndex));
                return;
            }
            beginCodeAttempt(method, format, pairingIndex);
            return;
        }
        sendEncryptedJson("pair/abort", Map.of("pairing_index", pairingIndex, "reason", "method_not_supported"));
    }

    private void beginCodeAttempt(String method, String format, int pairingIndexAtActivate) {
        pendingPairing = null;
        CodeAttempt attempt = new CodeAttempt(method, format, pairingIndexAtActivate);
        codeAttempt = attempt;
        Map<String, Object> initPayload = new LinkedHashMap<>();
        initPayload.put("pairing_index", pairingIndexAtActivate);
        if ("dynamic_pairing_code".equals(method)) {
            attempt.nonceB = Cpace.sampleScalar();
            attempt.commitB = PairingCode.commit(attempt.nonceB);
            initPayload.put("commit_B", b64(attempt.commitB));
        }
        sendEncryptedJson("client/pair-init", initPayload);
    }

    private void handleServerPairInit(Map<String, Object> payload) {
        CodeAttempt attempt = codeAttempt;
        if (attempt == null || !"dynamic_pairing_code".equals(attempt.method)) {
            return; // sequence violation on a superseded/absent attempt: silently discarded.
        }
        if (!pairingWindow.admitDynamicRound()) {
            sendEncryptedJson("pair/abort",
                    Map.of("pairing_index", attempt.pairingIndex, "reason", "pairing_code_mismatch"));
            codeAttempt = null;
            return;
        }
        if (attempt.round == 1) {
            Object nonceAField = payload.get("nonce_A");
            if (nonceAField == null) {
                close(); // protocol error: first round MUST carry nonce_A.
                return;
            }
            attempt.nonceA = b64decode(String.valueOf(nonceAField));
            byte[] h = handshakeResult.handshakeHash();
            attempt.prs = "digits".equals(attempt.format)
                    ? PairingCode.digitsCode(h, attempt.nonceA, attempt.nonceB)
                    : PairingCode.qrCode(h, attempt.nonceA, attempt.nonceB);
            emitPairingCode(attempt.format, attempt.prs);
        }
        // Nothing further to send here; the client awaits server/pair-auth once the operator enters
        // the emitted code.
    }

    private void emitPairingCode(String format, byte[] code) {
        if ("qr_code".equals(format)) {
            System.out.println("Pairing code (scan/enter): "
                    + PairingToken.encode(PairingToken.VERSION_DYNAMIC_QR_CODE, code));
        } else {
            String digits = new String(code, StandardCharsets.US_ASCII);
            System.out.println("Pairing code: " + digits.substring(0, 3) + "-" + digits.substring(3));
        }
    }

    private void handleServerPairAuth(Map<String, Object> payload) {
        CodeAttempt attempt = codeAttempt;
        if (attempt == null) {
            return;
        }
        if ("static_pairing_code".equals(attempt.method)) {
            if (!pairingWindow.admitStaticAttempt()) {
                sendEncryptedJson("pair/abort",
                        Map.of("pairing_index", attempt.pairingIndex, "reason", "pairing_code_mismatch"));
                codeAttempt = null;
                return;
            }
            attempt.prs = PairingCode.staticCodePrs(pairingStore.staticPairingCode());
        }
        byte[] ya = b64decode(String.valueOf(payload.get("pake_msg_1")));
        byte[] sid = buildSid(attempt.pairingIndex, attempt.round);
        byte[] generator = Cpace.calculateGenerator(attempt.prs, new byte[0], sid);
        byte[] scalarB = Cpace.sampleScalar();
        byte[] yb = Cpace.scalarMultVfy(scalarB, generator);
        byte[] k = Cpace.scalarMultVfy(scalarB, ya);
        if (k == null) {
            close(); // protocol error: the server's share decodes to a low-order point.
            return;
        }
        attempt.sid = sid;
        attempt.ya = ya;
        attempt.yb = yb;
        attempt.isk = Cpace.isk(sid, k, ya, SERVER_AD, yb, CLIENT_AD);
        attempt.macKey = Cpace.macKey(sid, attempt.isk);
        sendEncryptedJson("client/pair-auth", Map.of("pake_msg_2", b64(yb)));
    }

    private void handleServerPairConfirm(Map<String, Object> payload) {
        CodeAttempt attempt = codeAttempt;
        if (attempt == null) {
            return;
        }
        byte[] serverKc = b64decode(String.valueOf(payload.get("server_kc")));
        byte[] expectedTa = Cpace.confirmationTag(attempt.macKey, attempt.ya, SERVER_AD);
        if (!MessageDigest.isEqual(serverKc, expectedTa)) {
            if ("dynamic_pairing_code".equals(attempt.method)) {
                attempt.round++;
                sendEncryptedJson("client/pair-retry", Map.of());
            } else {
                sendEncryptedJson("pair/abort",
                        Map.of("pairing_index", attempt.pairingIndex, "reason", "pairing_code_mismatch"));
                codeAttempt = null;
            }
            return;
        }
        byte[] clientKc = Cpace.confirmationTag(attempt.macKey, attempt.yb, CLIENT_AD);
        Map<String, Object> confirmPayload = new LinkedHashMap<>();
        confirmPayload.put("client_kc", b64(clientKc));
        if ("dynamic_pairing_code".equals(attempt.method)) {
            byte[] kWrapNonce = PairingWrap.wrapKey(PairingWrap.NONCE_LABEL, attempt.sid, attempt.isk);
            confirmPayload.put("wrapped_nonce_B", b64(PairingWrap.seal(suite, kWrapNonce, attempt.nonceB)));
        }
        sendEncryptedJson("client/pair-confirm", confirmPayload);
        pendingLongTermPsk = new byte[32];
        new SecureRandom().nextBytes(pendingLongTermPsk);
        byte[] kWrapPsk = PairingWrap.wrapKey(PairingWrap.PSK_LABEL, attempt.sid, attempt.isk);
        sendEncryptedJson("client/pair-finalize",
                Map.of("wrapped_psk", b64(PairingWrap.seal(suite, kWrapPsk, pendingLongTermPsk))));
        codeAttempt = null;
    }

    private byte[] buildSid(int pairingIndexAtActivate, int round) {
        byte[] prefix = "sendspin-pair-pake-v1".getBytes(StandardCharsets.US_ASCII);
        byte[] h = handshakeResult.handshakeHash();
        ByteBuffer buffer = ByteBuffer.allocate(prefix.length + h.length + 8);
        buffer.put(prefix).put(h).putInt(pairingIndexAtActivate).putInt(round);
        return buffer.array();
    }

    private static byte[] b64decode(String value) {
        return Base64.getUrlDecoder().decode(value);
    }

    private static String b64(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private void handlePairFinalize() {
        if (pendingLongTermPsk != null && pairingStore != null && serverId != null) {
            pairingStore.storeRecord(serverId, pendingLongTermPsk);
            System.out.println("Paired with server_id=" + serverId + "; long-term PSK persisted.");
        }
        pendingLongTermPsk = null;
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
        payload.put("artwork", artworkState.clientChannelsObject());
        sendEncryptedJson("client/state", payload);
    }

    private void handleStreamStart(Map<String, Object> payload) {
        @SuppressWarnings("unchecked")
        Map<String, Object> player = (Map<String, Object>) payload.get("player");
        if (player != null) {
            int sampleRate = ((Number) player.get("sample_rate")).intValue();
            int channels = ((Number) player.get("channels")).intValue();
            int bitDepth = ((Number) player.get("bit_depth")).intValue();
            String codec = String.valueOf(player.getOrDefault("codec", "pcm"));
            playerCodec = codec;
            flacDecoder = null;
            opusDecoder = null;
            try {
                switch (codec) {
                    case "flac" -> {
                        byte[] codecHeader = Base64.getDecoder().decode(String.valueOf(player.get("codec_header")));
                        flacDecoder = new FlacChunkDecoder(codecHeader);
                    }
                    case "opus" -> opusDecoder = new OpusChunkDecoder(sampleRate, channels);
                    default -> { /* 'pcm' needs no decoder */ }
                }
            } catch (Exception e) {
                System.err.println("failed to set up '" + codec + "' decoder: " + e.getMessage());
            }
            audioPlayer.setFormat(sampleRate, channels, bitDepth == 0 ? 16 : bitDepth);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> artwork = (Map<String, Object>) payload.get("artwork");
        if (artwork != null) {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> artworkChannels =
                    (List<Map<String, Object>>) artwork.getOrDefault("channels", List.of());
            artworkState.applyStreamStart(artworkChannels);
        }
    }

    private void handleStreamClear(Map<String, Object> payload) {
        List<String> roles = rolesOf(payload);
        if (roles == null || roles.contains("player")) {
            audioPlayer.clear();
        }
    }

    private void handleStreamEnd(Map<String, Object> payload) {
        List<String> roles = rolesOf(payload);
        if (roles == null || roles.contains("player")) {
            audioPlayer.clear();
        }
        if (roles == null || roles.contains("artwork")) {
            artworkState.clearAll();
        }
    }

    @SuppressWarnings("unchecked")
    private static List<String> rolesOf(Map<String, Object> payload) {
        return (List<String>) payload.get("roles");
    }

    private void handlePlayerAudio(byte[] message) {
        if (message.length < 13) {
            throw new IllegalStateException("player audio chunk shorter than 13 bytes");
        }
        ByteBuffer buffer = ByteBuffer.wrap(message, 1, 12).order(ByteOrder.BIG_ENDIAN);
        long serverTimestampUs = buffer.getLong();
        // send_ahead (next 4 bytes) only measures arrival delay; it does not affect scheduling.
        byte[] encoded = new byte[message.length - 13];
        System.arraycopy(message, 13, encoded, 0, encoded.length);
        byte[] pcm;
        try {
            pcm = decodePlayerAudio(encoded);
        } catch (Exception e) {
            System.err.println("failed to decode '" + playerCodec + "' audio chunk: " + e.getMessage());
            return;
        }

        long clientTimeUs = timeFilter.computeClientTime(serverTimestampUs)
                - (long) playerState.outputDelayMs() * 1000;
        long nowClientUs = System.nanoTime() / 1000;
        long deltaUs = clientTimeUs - nowClientUs;
        long playAtNanoTime = System.nanoTime() + deltaUs * 1000;
        audioPlayer.enqueue(playAtNanoTime, pcm);
    }

    private byte[] decodePlayerAudio(byte[] encoded) throws Exception {
        return switch (playerCodec) {
            case "flac" -> {
                FlacChunkDecoder decoder = flacDecoder;
                yield decoder == null ? encoded : decoder.decode(encoded);
            }
            case "opus" -> {
                OpusChunkDecoder decoder = opusDecoder;
                yield decoder == null ? encoded : decoder.decode(encoded);
            }
            default -> encoded;
        };
    }

    private void handleServerState(Map<String, Object> payload) {
        @SuppressWarnings("unchecked")
        Map<String, Object> metadata = (Map<String, Object>) payload.get("metadata");
        if (metadata != null) {
            handleMetadata(metadata);
        }
        // Other server/state role objects (color, controller, application-specific) are not
        // implemented by this minimal client and are ignored, per the "ignore inactive-role
        // objects" rule.
    }

    private void handleMetadata(Map<String, Object> metadata) {
        if (pendingMetadataTask != null) {
            pendingMetadataTask.cancel(false);
            pendingMetadataTask = null;
        }
        long timestamp = ((Number) metadata.get("timestamp")).longValue();
        long nowClientUs = System.nanoTime() / 1000;
        long nowServerUs = timeFilter.computeServerTime(nowClientUs);
        if (timestamp <= nowServerUs) {
            applyMetadata(metadata);
            return;
        }
        long targetClientUs = timeFilter.computeClientTime(timestamp);
        long delayUs = Math.max(0, targetClientUs - nowClientUs);
        pendingMetadataTask = scheduler.schedule(() -> applyMetadata(metadata), delayUs, TimeUnit.MICROSECONDS);
    }

    private void applyMetadata(Map<String, Object> metadata) {
        metadataState.apply(metadata);
        System.out.println("Now playing: " + metadataState);
        StateListener listener = stateListener;
        if (listener != null) {
            listener.onMetadataChanged(metadataState);
        }
    }

    private void handleArtworkBinary(int channel, byte[] message) {
        if (message.length < 2) {
            throw new IllegalStateException("artwork message shorter than 2 bytes");
        }
        int flags = message[1] & 0xFF;
        boolean cancel = (flags & 0b01) != 0;
        boolean announce = (flags & 0b10) != 0;
        if (cancel && announce) {
            throw new IllegalStateException("artwork message sets both cancel and announce bits");
        }
        if ((flags & ~0b11) != 0) {
            throw new IllegalStateException("artwork message sets a reserved flag bit");
        }
        if (cancel) {
            if (message.length != 2) {
                throw new IllegalStateException("artwork cancel message longer than 2 bytes");
            }
            artworkState.onCancel(channel);
            return;
        }
        if (announce) {
            if (message.length != 14) {
                throw new IllegalStateException("artwork announce message length is not 14 bytes");
            }
            ByteBuffer buffer = ByteBuffer.wrap(message, 2, 12).order(ByteOrder.BIG_ENDIAN);
            long timestamp = buffer.getLong();
            long totalSize = buffer.getInt() & 0xFFFFFFFFL;
            artworkState.onAnnounce(channel, timestamp, totalSize);
            if (totalSize == 0) {
                scheduleArtworkApply(channel, timestamp);
            }
            return;
        }
        byte[] data = new byte[message.length - 2];
        System.arraycopy(message, 2, data, 0, data.length);
        ArtworkState.PendingImage completed = artworkState.onPart(channel, data);
        if (completed != null) {
            scheduleArtworkApply(channel, completed.timestamp());
        }
    }

    private void scheduleArtworkApply(int channel, long timestamp) {
        long nowClientUs = System.nanoTime() / 1000;
        long nowServerUs = timeFilter.computeServerTime(nowClientUs);
        if (timestamp <= nowServerUs) {
            applyArtwork(channel, timestamp);
            return;
        }
        long targetClientUs = timeFilter.computeClientTime(timestamp);
        long delayUs = Math.max(0, targetClientUs - nowClientUs);
        scheduler.schedule(() -> applyArtwork(channel, timestamp), delayUs, TimeUnit.MICROSECONDS);
    }

    private void applyArtwork(int channel, long timestamp) {
        byte[] data = artworkState.applyPending(channel, timestamp);
        if (data == null) {
            return; // superseded by a newer announce/cancel since scheduling
        }
        if (data.length == 0) {
            System.out.println("Artwork channel " + channel + " cleared");
        } else {
            System.out.println("Artwork channel " + channel + " updated (" + data.length + " bytes)");
        }
        StateListener listener = stateListener;
        if (listener != null) {
            listener.onArtworkChanged(channel, data);
        }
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
        notifyPlayerStateChanged();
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
            if (pendingMetadataTask != null) {
                pendingMetadataTask.cancel(false);
            }
            scheduler.shutdownNow();
            audioPlayer.close();
            if (webSocket != null) {
                webSocket.sendClose(WebSocket.NORMAL_CLOSURE, "client/goodbye");
            }
        }
    }

    /**
     * Notified of {@code metadata@v1}/{@code artwork@v1} state changes and {@code player@v1}
     * volume/mute changes, for use by an optional UI such as the bundled Swing GUI. All methods
     * are invoked on internal client threads (scheduler or WebSocket listener callbacks), never on
     * a UI thread; implementations must hop to the UI thread themselves (e.g. via
     * {@code SwingUtilities.invokeLater}).
     */
    public interface StateListener {
        /** Invoked once a {@code server/state} metadata update has taken effect (after any scheduling). */
        default void onMetadataChanged(MetadataState metadata) {
        }

        /**
         * Invoked once a scheduled artwork image for {@code channel} has taken effect; {@code imageData}
         * is empty when the channel's artwork was cleared.
         */
        default void onArtworkChanged(int channel, byte[] imageData) {
        }

        /** Invoked after a local or server-commanded volume/mute change has taken effect. */
        default void onPlayerStateChanged(int volume, boolean muted) {
        }
    }

    /** A code-based pairing attempt deferred until the operator opens the {@link PairingWindow}. */
    private record PendingPairing(String method, String format, int pairingIndex) {
    }

    /** Mutable per-attempt CPace state for the static/dynamic pairing code flows. */
    private static final class CodeAttempt {
        final String method;
        final String format;
        final int pairingIndex;
        int round = 1;
        byte[] prs;
        byte[] nonceA;
        byte[] nonceB;
        byte[] commitB;
        byte[] ya;
        byte[] yb;
        byte[] sid;
        byte[] isk;
        byte[] macKey;

        CodeAttempt(String method, String format, int pairingIndex) {
            this.method = method;
            this.format = format;
            this.pairingIndex = pairingIndex;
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
