package net.reini.sendspin.client;

import net.reini.sendspin.client.audio.AudioPlayer;
import net.reini.sendspin.client.discovery.MdnsAdvertiser;
import net.reini.sendspin.client.discovery.MdnsServerDiscovery;
import net.reini.sendspin.client.discovery.MdnsServerDiscovery.DiscoveredServer;
import net.reini.sendspin.client.identity.ClientIdentity;
import net.reini.sendspin.client.noise.CipherSuite;
import net.reini.sendspin.client.noise.X25519;
import net.reini.sendspin.client.pairing.PairingStore;
import net.reini.sendspin.client.pairing.PairingWindow;
import net.reini.sendspin.client.transport.SendspinClient;
import net.reini.sendspin.client.transport.server.SendspinConnectionServer;
import net.reini.sendspin.client.ui.SendspinClientFrame;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
import javax.sound.sampled.Mixer;

/**
 * Command-line entry point for the Sendspin pure-Java player client.
 *
 * <p>Usage: {@code sendspin-client [--gui] [ws://host:port/sendspin] | --listen [port]}
 *
 * <p>This client implements the {@code player@v1} role only: it establishes a Noise-encrypted
 * WebSocket connection to a Sendspin server, synchronizes its clock, and plays back synchronized PCM
 * audio chunks using {@code javax.sound.sampled}. The client supports the mandatory pairing PSK
 * method (printed on startup as a pairing token to enter into a server) as well as the
 * {@code static_pairing_code} (printed on startup) and {@code dynamic_pairing_code} (emitted to
 * the console once a pairing attempt derives it) PAKE-based methods; both are gesture-gated behind
 * a pairing window the operator opens by typing {@code pair} at the console.
 *
 * <p>Configuration needed for pairing (the client's pairing PSK) and pairing records (long-term
 * PSKs persisted per paired server), as well as an optional fixed server URI, are stored in
 * {@code ~/.config/sendspin/config.properties}.
 *
 * <p>If no server URI is given on the command line or configured as a fixed server, the client
 * browses mDNS for {@code _sendspin-server._tcp.local.} (the client-initiated discovery mode
 * defined by the spec) and connects to the first server found.
 *
 * <p>Passing {@code --listen [port]} instead switches to <b>server-initiated connections</b>
 * (RECOMMENDED by the spec): the client advertises itself via mDNS as
 * {@code _sendspin._tcp.local.} (port {@code 8928} by default) and accepts incoming WebSocket
 * connections from Sendspin servers that discover it, rather than dialing out itself.
 *
 * <p>Passing {@code --gui} additionally opens a minimal Swing window displaying the current
 * {@code metadata@v1} track information and {@code artwork@v1} album art, with a volume slider and
 * mute checkbox controlling the {@code player@v1} state.
 */
public final class SendspinClientApp {

    private static final Duration DISCOVERY_TIMEOUT = Duration.ofSeconds(5);
    private static final int DEFAULT_LISTEN_PORT = 8928;
    private static final String LISTEN_PATH = "/sendspin";

    private SendspinClientApp() {
    }

    public static void main(String[] args) throws Exception {
        boolean gui = false;
        List<String> remaining = new java.util.ArrayList<>();
        for (String arg : args) {
            if ("--gui".equals(arg)) {
                gui = true;
            } else {
                remaining.add(arg);
            }
        }
        args = remaining.toArray(new String[0]);

        Path identityFile = Path.of(System.getProperty("user.home"), ".config", "sendspin", "identity.key");
        Path configFile = Path.of(System.getProperty("user.home"), ".config", "sendspin", "config.properties");
        ClientIdentity identity = ClientIdentity.loadOrCreate(identityFile);
        PairingStore pairingStore = PairingStore.loadOrCreate(configFile);
        System.out.println("client_id: " + identity.clientId());
        System.out.println("pairing token (enter into a server to pair): "
                + pairingStore.pairingToken(X25519.encodePublicKey(identity.keyPair().getPublic())));
        System.out.println("static pairing code (for a server's 'static_pairing_code' method): "
                + pairingStore.staticPairingCode());
        Mixer.Info audioOutputDevice = resolveAudioOutputDevice(pairingStore);

        if (args.length >= 1 && "--listen".equals(args[0])) {
            int port = args.length >= 2 ? Integer.parseInt(args[1]) : DEFAULT_LISTEN_PORT;
            runListening(identity, pairingStore, port, audioOutputDevice, gui);
            return;
        }

        URI uri;
        if (args.length >= 1) {
            uri = URI.create(args[0]);
        } else {
            uri = pairingStore.fixedServerUri().isPresent()
                    ? pairingStore.fixedServerUri().get()
                    : discoverServerUri();
        }

        CountDownLatch shutdownLatch = new CountDownLatch(1);
        SendspinClient client = new SendspinClient(uri, identity, CipherSuite.CHACHA20_POLY1305, pairingStore,
                pairingStore.clientName(), audioOutputDevice);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            client.close();
            shutdownLatch.countDown();
        }));

        client.connect().join();
        System.out.println("Connected to " + uri + ", playing synchronized audio. Press Ctrl+C to exit.");
        startPairingGestureListener(client);
        if (gui) {
            showGui(client);
        }
        shutdownLatch.await();
    }

    /**
     * Opens the optional Swing GUI ({@code --gui} command-line flag), displaying
     * {@code metadata@v1}/{@code artwork@v1} state and volume/mute controls for the given client.
     */
    private static void showGui(SendspinClient client) {
        javax.swing.SwingUtilities.invokeLater(() -> new SendspinClientFrame(client).setVisible(true));
    }

    /**
     * Reads {@code "pair"} commands from stdin as the deliberate operator gesture required to open
     * the code-based pairing flows' gesture-gated {@link PairingWindow}: every
     * {@code static_pairing_code}/{@code dynamic_pairing_code} attempt is withheld until the
     * operator types {@code pair} and presses Enter.
     */
    private static void startPairingGestureListener(SendspinClient client) {
        System.out.println("Type 'pair' and press Enter to open the pairing window for a code-based pairing "
                + "attempt (static/dynamic pairing code).");
        Thread thread = new Thread(() -> {
            BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            try {
                String line;
                while ((line = reader.readLine()) != null) {
                    if ("pair".equalsIgnoreCase(line.trim())) {
                        client.openPairingWindow();
                        System.out.println(
                                "Pairing window open for " + PairingWindow.LIFETIME.toMinutes() + " minutes.");
                    }
                }
            } catch (IOException ignored) {
                // stdin closed; nothing more to read
            }
        }, "sendspin-pairing-gesture");
        thread.setDaemon(true);
        thread.start();
    }

    /**
     * Server-initiated mode: advertises this client via mDNS and accepts incoming WebSocket
     * connections from Sendspin servers, instead of dialing out to one.
     *
     * <p>Admission is simplified to "first connection wins": once a connection's first
     * {@code server/activate} is admitted, later incoming connections are rejected with
     * {@code client/goodbye} reason {@code 'concurrent_attempt'} until the admitted connection
     * closes. The spec's full activities-based ranking/arbitration (playback vs. pairing,
     * last-playback server, displacement) is not implemented.
     */
    private static void runListening(ClientIdentity identity, PairingStore pairingStore, int port,
            Mixer.Info audioOutputDevice, boolean gui) throws Exception {
        AtomicReference<SendspinClient> admitted = new AtomicReference<>();
        SendspinConnectionServer connectionServer = new SendspinConnectionServer(port, LISTEN_PATH, () -> {
            SendspinClient client = new SendspinClient(null, identity, CipherSuite.CHACHA20_POLY1305, pairingStore,
                    pairingStore.clientName(), audioOutputDevice);
            client.setAdmissionGate(() -> {
                boolean admittedNow = admitted.compareAndSet(null, client);
                if (admittedNow) {
                    startPairingGestureListener(client);
                    if (gui) {
                        showGui(client);
                    }
                }
                return admittedNow;
            });
            return client.newListener();
        });
        connectionServer.start();

        MdnsAdvertiser advertiser = new MdnsAdvertiser(pairingStore.clientName(), port, LISTEN_PATH);
        advertiser.start();

        System.out.println("Listening for server-initiated connections on ws://<this-host>:" + port + LISTEN_PATH
                + " (advertised via mDNS as " + MdnsAdvertiser.SERVICE_TYPE + "). Press Ctrl+C to exit.");

        CountDownLatch shutdownLatch = new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            advertiser.close();
            try {
                connectionServer.close();
            } catch (IOException ignored) {
                // nothing more to do
            }
            SendspinClient active = admitted.get();
            if (active != null) {
                active.close();
            }
            shutdownLatch.countDown();
        }));
        shutdownLatch.await();
    }

    private static URI discoverServerUri() throws Exception {
        System.out.println("No server URI given; discovering via mDNS ("
                + MdnsServerDiscovery.SERVICE_TYPE + ")...");
        List<DiscoveredServer> servers = MdnsServerDiscovery.discover(DISCOVERY_TIMEOUT);
        if (servers.isEmpty()) {
            System.err.println("No Sendspin servers discovered via mDNS within "
                    + DISCOVERY_TIMEOUT.toSeconds() + "s. Pass a server URI explicitly: "
                    + "sendspin-client ws://<host>:<port>/<path>");
            System.exit(1);
            throw new IllegalStateException("unreachable");
        }
        DiscoveredServer chosen = servers.size() == 1 ? servers.get(0) : promptForServer(servers);
        System.out.println("Connecting to \"" + chosen.name() + "\" at " + chosen.toUri());
        return chosen.toUri();
    }

    private static DiscoveredServer promptForServer(List<DiscoveredServer> servers) throws IOException {
        System.out.println("Discovered " + servers.size() + " Sendspin servers:");
        for (int i = 0; i < servers.size(); i++) {
            DiscoveredServer server = servers.get(i);
            System.out.println("  [" + (i + 1) + "] " + server.name() + " (" + server.toUri() + ")");
        }
        BufferedReader reader =
                new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        while (true) {
            System.out.print("Select a server [1-" + servers.size() + "]: ");
            System.out.flush();
            String line = reader.readLine();
            if (line == null) {
                throw new IllegalStateException("No input available to select a server");
            }
            line = line.trim();
            try {
                int choice = Integer.parseInt(line);
                if (choice >= 1 && choice <= servers.size()) {
                    return servers.get(choice - 1);
                }
            } catch (NumberFormatException ignored) {
                // fall through to re-prompt
            }
            System.out.println("Invalid selection: \"" + line + "\". Please enter a number between 1 and "
                    + servers.size() + ".");
        }
    }

    /**
     * Resolves the audio output device (mixer) to play through: the one already stored in
     * {@code pairingStore}'s configuration, if any and still available; otherwise the sole
     * available device (if only one exists); otherwise the operator is prompted to pick one among
     * the discovered devices (and the choice is persisted for future runs). Returns {@code null} to
     * fall back to the platform's default output if no devices are enumerable.
     */
    private static Mixer.Info resolveAudioOutputDevice(PairingStore pairingStore) throws IOException {
        List<Mixer.Info> devices = AudioPlayer.availableOutputDevices();
        if (devices.isEmpty()) {
            return null;
        }
        Optional<String> configured = pairingStore.audioOutputDevice();
        if (configured.isPresent()) {
            for (Mixer.Info device : devices) {
                if (device.getName().equals(configured.get())) {
                    return device;
                }
            }
            System.out.println("Configured audio output device \"" + configured.get()
                    + "\" is no longer available; please choose another.");
        }
        Mixer.Info chosen = devices.size() == 1 ? devices.get(0) : promptForAudioOutputDevice(devices);
        pairingStore.setAudioOutputDevice(chosen.getName());
        System.out.println("Using audio output device: " + chosen.getName());
        return chosen;
    }

    private static Mixer.Info promptForAudioOutputDevice(List<Mixer.Info> devices) throws IOException {
        System.out.println("Multiple audio output devices found:");
        for (int i = 0; i < devices.size(); i++) {
            System.out.println("  [" + (i + 1) + "] " + devices.get(i).getName());
        }
        BufferedReader reader =
                new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        while (true) {
            System.out.print("Select an audio output device [1-" + devices.size() + "]: ");
            System.out.flush();
            String line = reader.readLine();
            if (line == null) {
                throw new IllegalStateException("No input available to select an audio output device");
            }
            line = line.trim();
            try {
                int choice = Integer.parseInt(line);
                if (choice >= 1 && choice <= devices.size()) {
                    return devices.get(choice - 1);
                }
            } catch (NumberFormatException ignored) {
                // fall through to re-prompt
            }
            System.out.println("Invalid selection: \"" + line + "\". Please enter a number between 1 and "
                    + devices.size() + ".");
        }
    }
}
