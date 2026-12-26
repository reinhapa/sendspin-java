package net.reini.sendspin.client.pairing;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Properties;

import net.reini.sendspin.client.noise.Psk;

/**
 * Persists the configuration needed for pairing and for a fixed (explicitly configured) Sendspin
 * server, in {@code ~/.sendspin/config.properties}:
 *
 * <ul>
 *   <li>{@code pairing_psk} - the client's long-lived, per-device pairing PSK (generated once from
 *       a CSPRNG on first use), distributed to operators as a {@link PairingToken}
 *   <li>{@code server_uri} - an optional fixed server URI that bypasses mDNS discovery
 *   <li>{@code pairing.<n>.server_id}/{@code pairing.<n>.psk} - up to {@link #MAX_RECORDS} persisted
 *       pairing records (long-term PSK per paired {@code server_id}), ordered least-recently-used
 *       first so the oldest is evicted first when a new pairing is established at capacity
 *   <li>{@code client_name} - the client's configurable display name sent as {@code name} in
 *       {@code client/hello}, generated once as {@code sendspin-java-xxxxxx} (a random 6-digit
 *       code) if not already configured
 *   <li>{@code audio_output_device} - the name of the selected audio output device (mixer), if the
 *       operator has picked one (or there is only one available)
 *   <li>{@code audio_output_volume} - the initial output volume percentage (0-100) applied on
 *       startup, if configured
 * </ul>
 */
public final class PairingStore {

    /** Per the spec, a client MUST be able to store at least 5 pairing records. */
    public static final int MAX_RECORDS = 5;

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    /** A persisted pairing record: the server's identity and the long-term PSK established with it. */
    public record Record(String serverId, byte[] psk) {
    }

    private final Path configFile;
    private final byte[] pairingPsk;
    private final List<Record> records;
    private volatile String serverUri;
    private final String staticPairingCode;
    private volatile String clientName;
    private volatile String audioOutputDevice;
    private volatile Integer audioOutputVolume;

    private PairingStore(Path configFile, byte[] pairingPsk, List<Record> records, String serverUri,
            String staticPairingCode, String clientName, String audioOutputDevice, Integer audioOutputVolume) {
        this.configFile = configFile;
        this.pairingPsk = pairingPsk;
        this.records = records;
        this.serverUri = serverUri;
        this.staticPairingCode = staticPairingCode;
        this.clientName = clientName;
        this.audioOutputDevice = audioOutputDevice;
        this.audioOutputVolume = audioOutputVolume;
    }

    public static PairingStore loadOrCreate(Path configFile) {
        Properties properties = new Properties();
        if (Files.isRegularFile(configFile)) {
            try (InputStream in = Files.newInputStream(configFile)) {
                properties.load(in);
            } catch (IOException e) {
                throw new UncheckedIOException("failed to load " + configFile, e);
            }
        }
        byte[] pairingPsk;
        String storedPsk = properties.getProperty("pairing_psk");
        boolean generated = storedPsk == null;
        if (generated) {
            pairingPsk = new byte[32];
            new SecureRandom().nextBytes(pairingPsk);
        } else {
            pairingPsk = B64D.decode(storedPsk);
        }
        List<Record> records = new ArrayList<>();
        for (int i = 0; i < MAX_RECORDS; i++) {
            String serverId = properties.getProperty("pairing." + i + ".server_id");
            String psk = properties.getProperty("pairing." + i + ".psk");
            if (serverId != null && psk != null) {
                records.add(new Record(serverId, B64D.decode(psk)));
            }
        }
        String serverUri = properties.getProperty("server_uri");
        String staticPairingCode = properties.getProperty("static_pairing_code");
        if (staticPairingCode == null) {
            staticPairingCode = String.format("%08d", new SecureRandom().nextInt(100_000_000));
            generated = true;
        }
        String clientName = properties.getProperty("client_name");
        if (clientName == null || clientName.isBlank()) {
            clientName = String.format("sendspin-java-%06d", new SecureRandom().nextInt(1_000_000));
            generated = true;
        }
        String audioOutputDevice = properties.getProperty("audio_output_device");
        String storedVolume = properties.getProperty("audio_output_volume");
        Integer audioOutputVolume = storedVolume == null || storedVolume.isBlank() ? null
                : Integer.valueOf(storedVolume);
        PairingStore store = new PairingStore(configFile, pairingPsk, records, serverUri, staticPairingCode,
                clientName, audioOutputDevice, audioOutputVolume);
        if (generated) {
            store.save();
        }
        return store;
    }

    /** The client's pairing PSK (category {@code 'pr'}). */
    public byte[] pairingPsk() {
        return pairingPsk;
    }

    public String pairingPskId() {
        return Psk.pskId(pairingPsk);
    }

    /** The pairing token (version 0) an operator enters into a server to begin the pairing PSK flow. */
    public String pairingToken(byte[] clientStaticPublicKeyRaw) {
        byte[] payload = new byte[64];
        System.arraycopy(clientStaticPublicKeyRaw, 0, payload, 0, 32);
        System.arraycopy(pairingPsk, 0, payload, 32, 32);
        return PairingToken.encode(PairingToken.VERSION_PAIRING_PSK, payload);
    }

    /**
     * The client's fixed, factory-provisioned {@code static_pairing_code} (category {@code 'static_pairing_code'}):
     * a CSPRNG-drawn 8-digit decimal value, generated once and persisted thereafter.
     */
    public String staticPairingCode() {
        return staticPairingCode;
    }

    /** An explicitly configured fixed server URI, bypassing mDNS discovery. */
    public Optional<URI> fixedServerUri() {
        return serverUri == null || serverUri.isBlank() ? Optional.empty() : Optional.of(URI.create(serverUri));
    }

    public synchronized void setFixedServerUri(URI uri) {
        this.serverUri = uri.toString();
        save();
    }

    /** The client's configurable display name, sent as {@code name} in {@code client/hello}. */
    public String clientName() {
        return clientName;
    }

    public synchronized void setClientName(String clientName) {
        this.clientName = clientName;
        save();
    }

    /** The configured audio output device (mixer) name, if one has been selected/stored. */
    public Optional<String> audioOutputDevice() {
        return audioOutputDevice == null || audioOutputDevice.isBlank() ? Optional.empty()
                : Optional.of(audioOutputDevice);
    }

    public synchronized void setAudioOutputDevice(String audioOutputDevice) {
        this.audioOutputDevice = audioOutputDevice;
        save();
    }

    /** The configured initial output volume percentage (0-100), if one has been set. */
    public OptionalInt audioOutputVolume() {
        return audioOutputVolume == null ? OptionalInt.empty() : OptionalInt.of(audioOutputVolume);
    }

    public synchronized void setAudioOutputVolume(int audioOutputVolume) {
        this.audioOutputVolume = Math.max(0, Math.min(100, audioOutputVolume));
        save();
    }

    /** Finds a persisted long-term PSK (category {@code 'lt'}) record by its {@code psk_id}, if any. */
    public synchronized Optional<Record> findByPskId(String pskId) {
        return records.stream().filter(r -> Psk.pskId(r.psk()).equals(pskId)).findFirst();
    }

    /**
     * Persists a new/updated pairing record, replacing any existing record for {@code serverId} and
     * evicting the least-recently-used record if storage is at capacity.
     */
    public synchronized void storeRecord(String serverId, byte[] psk) {
        records.removeIf(r -> r.serverId().equals(serverId));
        while (records.size() >= MAX_RECORDS) {
            records.remove(0);
        }
        records.add(new Record(serverId, psk));
        save();
    }

    public synchronized void removeRecord(String serverId) {
        if (records.removeIf(r -> r.serverId().equals(serverId))) {
            save();
        }
    }

    private void save() {
        Properties properties = new Properties();
        properties.setProperty("pairing_psk", B64.encodeToString(pairingPsk));
        properties.setProperty("static_pairing_code", staticPairingCode);
        properties.setProperty("client_name", clientName);
        if (serverUri != null && !serverUri.isBlank()) {
            properties.setProperty("server_uri", serverUri);
        }
        if (audioOutputDevice != null && !audioOutputDevice.isBlank()) {
            properties.setProperty("audio_output_device", audioOutputDevice);
        }
        if (audioOutputVolume != null) {
            properties.setProperty("audio_output_volume", String.valueOf(audioOutputVolume));
        }
        for (int i = 0; i < records.size(); i++) {
            Record record = records.get(i);
            properties.setProperty("pairing." + i + ".server_id", record.serverId());
            properties.setProperty("pairing." + i + ".psk", B64.encodeToString(record.psk()));
        }
        writeProperties(properties);
    }

    private void writeProperties(Properties properties) {
        try {
            if (configFile.getParent() != null) {
                Files.createDirectories(configFile.getParent());
            }
            try (OutputStream out = Files.newOutputStream(configFile)) {
                properties.store(out, "Sendspin client configuration - pairing PSK, pairing records, fixed server");
            }
        } catch (IOException e) {
            throw new UncheckedIOException("failed to save " + configFile, e);
        }
    }
}
