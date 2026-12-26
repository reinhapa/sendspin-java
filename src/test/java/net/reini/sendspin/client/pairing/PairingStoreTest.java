package net.reini.sendspin.client.pairing;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import net.reini.sendspin.client.noise.Psk;

class PairingStoreTest {

    @TempDir
    Path tempDir;

    private Path configFile() {
        return tempDir.resolve("config.properties");
    }

    @Test
    void generatesAndPersistsAPairingPskAcrossReloads() {
        PairingStore first = PairingStore.loadOrCreate(configFile());
        byte[] psk = first.pairingPsk();

        PairingStore second = PairingStore.loadOrCreate(configFile());

        assertArrayEquals(psk, second.pairingPsk());
        assertEquals(Psk.pskId(psk), second.pairingPskId());
    }

    @Test
    void storesAndFindsPairingRecordsByPskId() {
        PairingStore store = PairingStore.loadOrCreate(configFile());
        byte[] psk = randomBytes();
        store.storeRecord("server-a", psk);

        Optional<PairingStore.Record> found = store.findByPskId(Psk.pskId(psk));

        assertTrue(found.isPresent());
        assertEquals("server-a", found.get().serverId());
        assertArrayEquals(psk, found.get().psk());
    }

    @Test
    void recordsSurviveReload() {
        byte[] psk = randomBytes();
        PairingStore.loadOrCreate(configFile()).storeRecord("server-a", psk);

        PairingStore reloaded = PairingStore.loadOrCreate(configFile());

        assertTrue(reloaded.findByPskId(Psk.pskId(psk)).isPresent());
    }

    @Test
    void evictsTheOldestRecordWhenAtCapacity() {
        PairingStore store = PairingStore.loadOrCreate(configFile());
        byte[][] psks = new byte[PairingStore.MAX_RECORDS + 1][];
        for (int i = 0; i < psks.length; i++) {
            psks[i] = randomBytes();
            store.storeRecord("server-" + i, psks[i]);
        }

        assertFalse(store.findByPskId(Psk.pskId(psks[0])).isPresent());
        for (int i = 1; i < psks.length; i++) {
            assertTrue(store.findByPskId(Psk.pskId(psks[i])).isPresent());
        }
    }

    @Test
    void storesAndReadsAFixedServerUri() {
        PairingStore store = PairingStore.loadOrCreate(configFile());
        store.setFixedServerUri(URI.create("ws://example.local:8927/sendspin"));

        PairingStore reloaded = PairingStore.loadOrCreate(configFile());

        assertEquals(Optional.of(URI.create("ws://example.local:8927/sendspin")), reloaded.fixedServerUri());
    }

    private static byte[] randomBytes() {
        byte[] data = new byte[32];
        new SecureRandom().nextBytes(data);
        return data;
    }
}
