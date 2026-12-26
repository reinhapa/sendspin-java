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

### Server-initiated connections

The spec RECOMMENDS **server-initiated connections**: the client advertises itself via mDNS and
Sendspin servers discover and connect to it, instead of the client dialing out. Pass `--listen`
(optionally followed by a port, default `8928`) to switch to this mode:

```
./gradlew run --args="--listen"
```

In this mode the client advertises `_sendspin._tcp.local.` (TXT `path=/sendspin`,
`name=sendspin-java`) via `net.reini.sendspin.client.discovery.MdnsAdvertiser` and accepts incoming
WebSocket connections through a small hand-written RFC 6455 server
(`net.reini.sendspin.client.transport.server`), since the JDK's `java.net.http` package only ships a
WebSocket *client*. Upgrade requests carrying an `Origin` header are rejected, per the spec.

Admission of multiple simultaneous incoming connections is simplified to "first connection wins":
once one connection's handshake completes and its first `server/activate` is admitted, later
incoming connections are rejected with `client/goodbye` reason `'concurrent_attempt'` until the
admitted connection closes. The spec's full activities-based ranking/arbitration (playback vs.
pairing, last-playback server, displacement) is not implemented; see
[Scope and limitations](#scope-and-limitations).

On first run the client generates and persists a Curve25519 identity under
`~/.config/sendspin/identity.key`; its public key is the protocol's `client_id`.

### Audio output device selection

If more than one audio output device (mixer exposing a `SourceDataLine`) is available and none is
yet configured, the client lists the discovered devices on startup and prompts you to pick one by
number; with exactly one device, it is selected automatically. The choice is persisted under
`audio_output_device` in `~/.config/sendspin/config.properties`, so the prompt is only shown once;
edit that property (or delete it to be prompted again) to change the device later.

The initial output volume (0-100%) can be set via `audio_output_volume` in that same file; if
absent, the player starts at its default volume (70%).

### Optional GUI

Passing `--gui` in addition to any of the above modes opens a minimal Swing window
(`net.reini.sendspin.client.ui.SendspinClientFrame`) showing the current `metadata@v1` track
information and `artwork@v1` album art, with a volume slider and mute checkbox that control the
`player@v1` state (changes are reported to the server via `client/state`, just like a
server-initiated `server/command`):

```
./gradlew run --args="--gui ws://<server-host>:8927/sendspin"
./gradlew run --args="--gui --listen"
```

## Pairing

On startup the client prints a **pairing token** (`SP:0...`), encoding its `client_id` and a
randomly generated, per-device **pairing PSK**. Enter this token into a server's pairing UI (or
scan its QR code, if rendered) to start the mandatory **pairing PSK** flow: the server re-handshakes
to the pairing PSK, activates `'pairing'`, and the client replies with `client/pair-init` /
`client/pair-finalize`, delivering a freshly generated long-term PSK. Once the server acknowledges
with `server/pair-finalize`, the client persists a pairing record (the server's `server_id` and the
new long-term PSK) so subsequent connections authenticate with that server automatically.

All pairing configuration - the pairing PSK, up to 5 pairing records, an optional fixed server
URI that bypasses mDNS discovery, the client's display name, and the selected audio output device -
is stored in `~/.config/sendspin/config.properties`. To configure a fixed server instead of relying
on discovery or a command-line argument, set `server_uri` in that file, e.g.
`server_uri=ws://my-server.local:8927/sendspin`.

The client's name, sent as `name` in `client/hello` and used to advertise itself via mDNS in
`--listen` mode, defaults to `sendspin-java-xxxxxx` (a random 6-digit code generated once on first
use) and is persisted under `client_name`. To use a custom name, set `client_name` in that file,
e.g. `client_name=living-room-player`.

The client also implements both **code-based** pairing methods, which authenticate over an
unpaired (Sentinel-keyed) connection using **CPACE-X25519-SHA512** (a from-scratch, pure-Java PAKE
implementation, `net.reini.sendspin.client.pairing.Cpace`):

- **Static pairing code**: a fixed 8-digit code, generated once per device and printed on startup
  alongside the pairing token. Appropriate for devices with no display/speaker out-channel.
- **Dynamic pairing code**: a fresh 6-digit code derived per pairing attempt from a commit-and-reveal
  binding to the Noise handshake, printed to the console once the server starts the attempt.

Both are **gesture-gated**: a `static_pairing_code`/`dynamic_pairing_code` attempt is held back
(`client/pair-pending`) until the operator opens a 5-minute **pairing window** by typing `pair` and
pressing Enter at the console, standing in for a physical button press. Once the PAKE round's key
confirmation (`server_kc`/`client_kc`) succeeds, the new long-term PSK is sealed (`wrapped_psk`) and
revealed to the server, exactly as the pairing PSK flow's PSK is, and persisted the same way.

The in-band re-handshake that promotes an existing connection to a newly paired long-term PSK
without reconnecting is not implemented; reconnecting after pairing completes picks up the new
long-term PSK on the next handshake.

## Scope and limitations

This is a complete implementation of the connection handshake, clock synchronization, and the
`player@v1` role's control/audio messages, but it intentionally narrows a few areas of the (very
large) specification to keep the implementation tractable:

- **Codec**: `pcm`, `flac` and `opus` are all advertised and decoded, using the pure-Java jFLAC
  (`org.jflac:jflac-codec`) and Concentus (`io.github.jaredmdobson:concentus`) libraries for FLAC
  and Opus decoding, so no native codec libraries are required.
- **Pairing**: all three pairing methods - **pairing PSK**, **static pairing code**, and **dynamic
  pairing code** - are implemented (see [Pairing](#pairing)). Absent a pairing record for a server,
  the client falls back to the well-known **Sentinel PSK** and advertises
  `unpaired_access.enabled = true`, which lets servers that allow unpaired playback admit the
  connection without a prior pairing step.
- **Discovery**: the client can discover servers via mDNS browsing for `_sendspin-server._tcp.local.`
  (client-initiated connections), using a small dependency-free DNS-SD message parser
  (`net.reini.sendspin.client.discovery.MdnsServerDiscovery`). It can also advertise itself via mDNS
  as `_sendspin._tcp.local.` and accept incoming server-initiated WebSocket connections (`--listen`,
  see [Server-initiated connections](#server-initiated-connections)), but the full multi-server
  admission/arbitration rules (activities-based ranking, last-playback server, displacement) are
  simplified to "first connection wins, later ones rejected".
- **Roles**: `player@v1` (volume, mute, output delay, synchronized PCM playback), `metadata@v1`
  (track title/artist/album/year/progress, including scheduled updates), and `artwork@v1` (one
  album-art channel, requesting 512x512 JPEG; the announce/part/cancel binary image transfer and
  its clock-scheduled current/pending image semantics are implemented) are implemented. Received
  metadata/artwork are logged to the console, and can optionally be displayed - along with
  volume/mute controls - via the `--gui` Swing window (see [Optional GUI](#optional-gui)).
  `source@v1`, `controller@v1`, `visualizer@v1`, `color@v1` and multichannel speaker groups are not
  implemented.
- The in-band re-handshake that promotes a connection to a newly paired long-term PSK without
  reconnecting is not handled; the new PSK takes effect on the next connection instead.

See the package-level Javadoc on `net.reini.sendspin.client.transport.SendspinClient` for
the exact message flow implemented.

## Project layout

- `net.reini.sendspin.client.json` — minimal dependency-free JSON codec.
- `net.reini.sendspin.client.noise` — Noise Protocol Framework primitives (`KKpsk2`
  responder handshake, HKDF, AEAD cipher states, X25519 wrapper).
- `net.reini.sendspin.client.discovery` — pure-Java mDNS/DNS-SD browser for
  `_sendspin-server._tcp.local.` service discovery (client-initiated) and an mDNS advertiser for
  `_sendspin._tcp.local.` (server-initiated).
- `net.reini.sendspin.client.identity` — persistent client identity key pair.
- `net.reini.sendspin.client.pairing` — pairing token encoding, `~/.config/sendspin/config.properties`
  persistence (pairing PSK, static pairing code, pairing records, fixed server URI), the
  `CPACE-X25519-SHA512` PAKE implementation, pairing-code derivation/wrapping, and the gesture-gated
  pairing window used by the `static_pairing_code`/`dynamic_pairing_code` flows.
- `net.reini.sendspin.client.time` — the 2D Kalman clock-synchronization filter.
- `net.reini.sendspin.client.audio` — scheduled PCM playback via `javax.sound.sampled`, including
  output device (mixer) enumeration and selection.
- `net.reini.sendspin.client.protocol` — small protocol value types (binary message type
  tags, player state, metadata state, artwork channel/transfer state).
- `net.reini.sendspin.client.transport` — the `SendspinClient` orchestrating the WebSocket
  connection, handshake and message dispatch.
- `net.reini.sendspin.client.transport.server` — a minimal pure-Java RFC 6455 WebSocket *server*
  (HTTP Upgrade handshake + frame reader/writer) used to accept incoming server-initiated
  connections, since `java.net.http` only provides a WebSocket client.
- `net.reini.sendspin.client.ui` — the optional Swing GUI (`--gui`) displaying metadata/artwork and
  volume/mute controls.
