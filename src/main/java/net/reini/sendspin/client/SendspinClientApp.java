package net.reini.sendspin.client;

import net.reini.sendspin.client.discovery.MdnsServerDiscovery;
import net.reini.sendspin.client.discovery.MdnsServerDiscovery.DiscoveredServer;
import net.reini.sendspin.client.identity.ClientIdentity;
import net.reini.sendspin.client.noise.CipherSuite;
import net.reini.sendspin.client.transport.SendspinClient;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;

/**
 * Command-line entry point for the Sendspin pure-Java player client.
 *
 * <p>Usage: {@code sendspin-client [ws://host:port/sendspin]}
 *
 * <p>This client implements the {@code player@v1} role only: it establishes a Noise-encrypted
 * WebSocket connection to a Sendspin server, synchronizes its clock, and plays back synchronized PCM
 * audio chunks using {@code javax.sound.sampled}. Pairing (PAKE) is out of scope; the client relies
 * on the server's Sentinel / unpaired-access support.
 *
 * <p>If no server URI is given on the command line, the client browses mDNS for
 * {@code _sendspin-server._tcp.local.} (the client-initiated discovery mode defined by the spec) and
 * connects to the first server found.
 */
public final class SendspinClientApp {

    private static final Duration DISCOVERY_TIMEOUT = Duration.ofSeconds(5);

    private SendspinClientApp() {
    }

    public static void main(String[] args) throws Exception {
        URI uri = args.length >= 1 ? URI.create(args[0]) : discoverServerUri();
        Path identityFile = Path.of(System.getProperty("user.home"), ".sendspin", "identity.key");
        ClientIdentity identity = ClientIdentity.loadOrCreate(identityFile);
        System.out.println("client_id: " + identity.clientId());

        CountDownLatch shutdownLatch = new CountDownLatch(1);
        SendspinClient client = new SendspinClient(uri, identity, CipherSuite.CHACHA20_POLY1305);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            client.close();
            shutdownLatch.countDown();
        }));

        client.connect().join();
        System.out.println("Connected to " + uri + ", playing synchronized audio. Press Ctrl+C to exit.");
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
}
