# sendspin-java

A pure-Java 25 client implementation of the [Sendspin protocol](https://github.com/Sendspin/spec)
(`player@v1` role), built as a Gradle project with **zero external runtime dependencies**:

- WebSocket transport: `java.net.http.HttpClient` / `java.net.http.WebSocket` (JDK built-in).
- Audio output: `javax.sound.sampled` (`SourceDataLine`), JDK built-in.
- Cryptography (Noise `KKpsk2` handshake): `java.security`/`javax.crypto` built-in providers
  (`XDH`/X25519 key agreement, `ChaCha20-Poly1305`, `AES/GCM/NoPadding`, `HmacSHA256`, `SHA-256`).
- JSON encoding/decoding: a small hand-written parser/writer (`net.reini.sendspin.client.json.Json`).

## Building and running

```
./gradlew build
./gradlew run --args="ws://<server-host>:8927/sendspin"
```

(or, with a system-installed Gradle: `gradle build`, `gradle run --args="..."`)

If no server URI is given, the client instead browses mDNS for `_sendspin-server._tcp.local.`
(the spec's client-initiated discovery service type). If exactly one server is found it connects
automatically; if more than one is found, it lists them and prompts you to pick one by number:

```
./gradlew run
```

On first run the client generates and persists a Curve25519 identity under
`~/.sendspin/identity.key`; its public key is the protocol's `client_id`.

## Scope and limitations

This is a complete implementation of the connection handshake, clock synchronization, and the
`player@v1` role's control/audio messages, but it intentionally narrows a few areas of the (very
large) specification to keep the implementation tractable:

- **Codec**: only `pcm` (16-bit, the format every Sendspin server MUST support) is advertised and
  decoded. `flac`/`opus` decoding is not implemented.
- **Pairing**: no PAKE-based pairing flows (`pairing_psk` code exchange, `static_pairing_code`,
  `dynamic_pairing_code`) are implemented. The client always falls back to the well-known **Sentinel
  PSK** and advertises `unpaired_access.enabled = true`, which lets servers that allow unpaired
  playback admit the connection without a prior pairing step.
- **Discovery**: the client can discover servers via mDNS browsing for `_sendspin-server._tcp.local.`
  (client-initiated connections), using a small dependency-free DNS-SD message parser
  (`net.reini.sendspin.client.discovery.MdnsServerDiscovery`); server-initiated connections (the
  client advertising `_sendspin._tcp.local.` and listening for incoming connections) are not
  implemented.
- **Roles**: only `player@v1` is implemented (volume, mute, output delay, synchronized PCM playback).
  `source@v1`, `controller@v1`, `metadata@v1`, `artwork@v1`, `visualizer@v1`, `color@v1` and
  multichannel speaker groups are not implemented.
- Re-handshakes (key rotation / unpaired-session promotion after pairing) are not handled.

See the package-level Javadoc on `net.reini.sendspin.client.transport.SendspinClient` for
the exact message flow implemented.

## Project layout

- `net.reini.sendspin.client.json` — minimal dependency-free JSON codec.
- `net.reini.sendspin.client.noise` — Noise Protocol Framework primitives (`KKpsk2`
  responder handshake, HKDF, AEAD cipher states, X25519 wrapper).
- `net.reini.sendspin.client.discovery` — pure-Java mDNS/DNS-SD browser for
  `_sendspin-server._tcp.local.` service discovery.
- `net.reini.sendspin.client.identity` — persistent client identity key pair.
- `net.reini.sendspin.client.time` — the 2D Kalman clock-synchronization filter.
- `net.reini.sendspin.client.audio` — scheduled PCM playback via `javax.sound.sampled`.
- `net.reini.sendspin.client.protocol` — small protocol value types (binary message type
  tags, player state).
- `net.reini.sendspin.client.transport` — the `SendspinClient` orchestrating the WebSocket
  connection, handshake and message dispatch.
