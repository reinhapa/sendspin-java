package net.reini.sendspin.client;

import net.reini.sendspin.client.identity.ClientIdentity;
import net.reini.sendspin.client.noise.CipherSuite;
import net.reini.sendspin.client.transport.SendspinClient;
import java.net.URI;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;

/**
 * Command-line entry point for the Sendspin pure-Java player client.
 *
 * <p>Usage: {@code sendspin-client ws://host:port/sendspin}
 *
 * <p>This client implements the {@code player@v1} role only: it establishes a Noise-encrypted
 * WebSocket connection to a Sendspin server, synchronizes its clock, and plays back synchronized PCM
 * audio chunks using {@code javax.sound.sampled}. Discovery (mDNS) and pairing (PAKE) are out of
 * scope; the client relies on direct connection to a known server URI and on the server's Sentinel /
 * unpaired-access support.
 */
public final class SendspinClientApp {

    private SendspinClientApp() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: sendspin-client ws://<host>:<port>/<path>");
            System.exit(1);
            return;
        }
        URI uri = URI.create(args[0]);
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
}
