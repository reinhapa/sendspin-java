package net.reini.sendspin.client.identity;

import net.reini.sendspin.client.noise.X25519;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.XECPrivateKey;
import java.util.Arrays;
import java.util.Base64;

/**
 * The client's persistent Curve25519 static identity key pair, whose public key (base64url, no
 * padding, 43 characters) is the {@code client_id} used throughout the protocol.
 *
 * <p>The key pair is persisted to disk as the concatenation of the 32-byte raw private scalar and
 * the 32-byte raw public key, so that it can be reloaded without needing to re-derive the public
 * key from the private one (which the JDK's {@code XDH} API does not expose directly).
 */
public final class ClientIdentity {

    private final KeyPair keyPair;
    private final String clientId;

    private ClientIdentity(KeyPair keyPair) {
        this.keyPair = keyPair;
        this.clientId = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(X25519.encodePublicKey(keyPair.getPublic()));
    }

    public static ClientIdentity loadOrCreate(Path storageFile) {
        try {
            if (Files.isRegularFile(storageFile)) {
                byte[] raw = Files.readAllBytes(storageFile);
                if (raw.length != 2 * X25519.KEY_LEN) {
                    throw new IllegalStateException("corrupt identity file: " + storageFile);
                }
                byte[] rawPrivate = Arrays.copyOfRange(raw, 0, X25519.KEY_LEN);
                byte[] rawPublic = Arrays.copyOfRange(raw, X25519.KEY_LEN, raw.length);
                PrivateKey privateKey = X25519.decodePrivateKey(rawPrivate);
                PublicKey publicKey = X25519.decodePublicKey(rawPublic);
                return new ClientIdentity(new KeyPair(publicKey, privateKey));
            }
            KeyPair generated = X25519.generateKeyPair();
            if (storageFile.getParent() != null) {
                Files.createDirectories(storageFile.getParent());
            }
            byte[] rawPrivate = rawPrivateKey(generated.getPrivate());
            byte[] rawPublic = X25519.encodePublicKey(generated.getPublic());
            byte[] combined = new byte[rawPrivate.length + rawPublic.length];
            System.arraycopy(rawPrivate, 0, combined, 0, rawPrivate.length);
            System.arraycopy(rawPublic, 0, combined, rawPrivate.length, rawPublic.length);
            Files.write(storageFile, combined);
            return new ClientIdentity(generated);
        } catch (IOException e) {
            throw new UncheckedIOException("failed to load or create client identity", e);
        }
    }

    private static byte[] rawPrivateKey(PrivateKey privateKey) {
        if (privateKey instanceof XECPrivateKey xec && xec.getScalar().isPresent()) {
            return xec.getScalar().get();
        }
        throw new IllegalStateException("cannot extract raw X25519 private key bytes");
    }

    public KeyPair keyPair() {
        return keyPair;
    }

    public String clientId() {
        return clientId;
    }
}
