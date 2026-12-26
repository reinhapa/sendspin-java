package net.reini.sendspin.client.discovery;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A minimal, dependency-free mDNS/DNS-SD browser that discovers Sendspin servers advertising
 * {@code _sendspin-server._tcp.local.} on the standard multicast DNS group (224.0.0.251:5353 /
 * [ff02::fb]:5353), per the Sendspin spec's "client-initiated connections" discovery section.
 *
 * <p>This is a bare-bones DNS message reader/writer: it only understands the record types needed
 * for DNS-SD service discovery (PTR, SRV, TXT, A, AAAA) and does not implement full mDNS semantics
 * (e.g. cache-flush bits, known-answer suppression, continuous monitoring) — it performs a single
 * one-shot query/collect cycle suitable for picking a server at startup.
 */
public final class MdnsServerDiscovery {

    public static final String SERVICE_TYPE = "_sendspin-server._tcp.local.";
    private static final String MDNS_ADDRESS_V4 = "224.0.0.251";
    private static final int MDNS_PORT = 5353;
    private static final String DEFAULT_PATH = "/sendspin";

    private MdnsServerDiscovery() {
    }

    /** A discovered Sendspin server, as advertised via {@code _sendspin-server._tcp.local.}. */
    public record DiscoveredServer(String name, InetAddress address, int port, String path) {

        public URI toUri() {
            String host = address instanceof Inet6Address
                    ? "[" + address.getHostAddress() + "]"
                    : address.getHostAddress();
            return URI.create("ws://" + host + ":" + port + path);
        }
    }

    /**
     * Sends a single DNS-SD {@code PTR} query for {@link #SERVICE_TYPE} on the local network and
     * collects responses until {@code timeout} elapses.
     *
     * @return discovered servers, in the order their answers were first received
     */
    public static List<DiscoveredServer> discover(Duration timeout) throws IOException {
        Map<String, DiscoveredServer> byName = new LinkedHashMap<>();
        try (MulticastSocket socket = new MulticastSocket(MDNS_PORT)) {
            socket.setSoTimeout(250);
            InetAddress group = InetAddress.getByName(MDNS_ADDRESS_V4);
            joinOnAllInterfaces(socket, group);

            byte[] query = DnsMessage.buildPtrQuery(SERVICE_TYPE);
            socket.send(new DatagramPacket(query, query.length, new InetSocketAddress(group, MDNS_PORT)));

            Instant deadline = Instant.now().plus(timeout);
            byte[] buf = new byte[65535];
            while (Instant.now().isBefore(deadline)) {
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                try {
                    socket.receive(packet);
                } catch (SocketTimeoutException timeoutException) {
                    continue;
                }
                try {
                    DnsMessage message = DnsMessage.parse(packet.getData(), packet.getLength());
                    for (DiscoveredServer server : message.extractServers(SERVICE_TYPE, DEFAULT_PATH)) {
                        byName.putIfAbsent(server.name(), server);
                    }
                } catch (RuntimeException malformed) {
                    // ignore malformed/unrelated mDNS packets from other services on the network
                }
            }
        }
        return List.copyOf(byName.values());
    }

    /**
     * Convenience helper: discovers servers and returns the first one found, if any.
     */
    public static DiscoveredServer discoverFirst(Duration timeout) throws IOException {
        List<DiscoveredServer> found = discover(timeout);
        return found.isEmpty() ? null : found.get(0);
    }

    private static void joinOnAllInterfaces(MulticastSocket socket, InetAddress group) {
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces.hasMoreElements()) {
                NetworkInterface netIf = interfaces.nextElement();
                try {
                    if (netIf.isUp() && !netIf.isLoopback() && netIf.supportsMulticast()) {
                        socket.joinGroup(new InetSocketAddress(group, MDNS_PORT), netIf);
                    }
                } catch (IOException ignored) {
                    // some interfaces may not support joining; skip them
                }
            }
        } catch (IOException ignored) {
            // fall back silently; the socket may still receive responses on the default interface
        }
    }

    /** Minimal DNS wire-format reader/writer, enough for DNS-SD discovery. */
    static final class DnsMessage {

        private final byte[] data;
        private final int length;
        private int pos;
        private final List<Record> answers = new ArrayList<>();

        private DnsMessage(byte[] data, int length) {
            this.data = data;
            this.length = length;
        }

        static byte[] buildPtrQuery(String serviceType) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            writeShort(out, 0); // transaction id (unused for mDNS)
            writeShort(out, 0); // flags: standard query
            writeShort(out, 1); // qdcount
            writeShort(out, 0); // ancount
            writeShort(out, 0); // nscount
            writeShort(out, 0); // arcount
            writeName(out, serviceType);
            writeShort(out, 12); // QTYPE PTR
            writeShort(out, 1); // QCLASS IN
            return out.toByteArray();
        }

        static DnsMessage parse(byte[] data, int length) {
            DnsMessage message = new DnsMessage(data, length);
            message.pos = 2; // skip transaction id (2 bytes)
            message.pos += 2; // skip flags (unused for mDNS parsing, 2 bytes)
            int qdcount = message.readUnsignedShort();
            int ancount = message.readUnsignedShort();
            int nscount = message.readUnsignedShort();
            int arcount = message.readUnsignedShort();
            for (int i = 0; i < qdcount; i++) {
                message.readName();
                message.pos += 4; // QTYPE + QCLASS
            }
            int total = ancount + nscount + arcount;
            for (int i = 0; i < total; i++) {
                message.answers.add(message.readRecord());
            }
            return message;
        }

        List<DiscoveredServer> extractServers(String serviceType, String defaultPath) {
            Map<String, String> ptrTargets = new HashMap<>(); // target instance name -> service type
            Map<String, Record> srvByInstance = new HashMap<>();
            Map<String, Map<String, String>> txtByInstance = new HashMap<>();
            Map<String, InetAddress> addressByHost = new HashMap<>();

            for (Record record : answers) {
                switch (record.type) {
                    case 12 -> { // PTR
                        if (serviceType.equalsIgnoreCase(record.name)) {
                            ptrTargets.put(record.ptrTarget, record.ptrTarget);
                        }
                    }
                    case 33 -> srvByInstance.put(record.name, record); // SRV
                    case 16 -> txtByInstance.put(record.name, record.txtEntries()); // TXT
                    case 1 -> addressByHost.put(record.name, record.ipv4Address()); // A
                    case 28 -> addressByHost.putIfAbsent(record.name, record.ipv6Address()); // AAAA
                    default -> { /* ignore unrelated record types */ }
                }
            }

            List<DiscoveredServer> servers = new ArrayList<>();
            for (String instance : ptrTargets.keySet()) {
                Record srv = srvByInstance.get(instance);
                if (srv == null) {
                    continue;
                }
                InetAddress address = addressByHost.get(srv.srvTarget);
                if (address == null) {
                    continue;
                }
                Map<String, String> txt = txtByInstance.getOrDefault(instance, Map.of());
                String path = txt.getOrDefault("path", defaultPath);
                String friendlyName = txt.getOrDefault("name", stripServiceSuffix(instance));
                servers.add(new DiscoveredServer(friendlyName, address, srv.srvPort, path));
            }
            return servers;
        }

        private static String stripServiceSuffix(String instanceName) {
            int dot = instanceName.indexOf('.');
            return dot > 0 ? instanceName.substring(0, dot) : instanceName;
        }

        private Record readRecord() {
            Record record = new Record();
            record.name = readName();
            record.type = readUnsignedShort();
            record.dnsClass = readUnsignedShort();
            pos += 4; // TTL
            int rdLength = readUnsignedShort();
            int rdStart = pos;
            switch (record.type) {
                case 12 -> record.ptrTarget = readName(); // PTR
                case 33 -> { // SRV: priority, weight, port, target
                    pos += 4;
                    record.srvPort = readUnsignedShort();
                    record.srvTarget = readName();
                }
                case 16 -> record.rawTxt = readBytes(rdStart, rdLength); // TXT
                case 1 -> record.rawA = readBytes(rdStart, rdLength); // A
                case 28 -> record.rawAaaa = readBytes(rdStart, rdLength); // AAAA
                default -> { /* skip unknown record data */ }
            }
            pos = rdStart + rdLength;
            return record;
        }

        private byte[] readBytes(int start, int len) {
            byte[] result = new byte[len];
            System.arraycopy(data, start, result, 0, len);
            return result;
        }

        private int readUnsignedShort() {
            int value = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
            pos += 2;
            return value;
        }

        private String readName() {
            StringBuilder sb = new StringBuilder();
            readNameInto(sb, pos, 0);
            pos = nameEndPos;
            return sb.toString();
        }

        private int nameEndPos;

        private void readNameInto(StringBuilder sb, int at, int depth) {
            if (depth > 32) {
                throw new IllegalStateException("DNS name compression pointer loop");
            }
            int cursor = at;
            boolean firstJump = true;
            int afterFirstLabelSet = -1;
            while (true) {
                int len = data[cursor] & 0xFF;
                if (len == 0) {
                    cursor++;
                    if (firstJump) {
                        afterFirstLabelSet = cursor;
                    }
                    break;
                }
                if ((len & 0xC0) == 0xC0) {
                    int pointer = ((len & 0x3F) << 8) | (data[cursor + 1] & 0xFF);
                    if (firstJump) {
                        afterFirstLabelSet = cursor + 2;
                    }
                    readNameInto(sb, pointer, depth + 1);
                    cursor = afterFirstLabelSet;
                    break;
                }
                if (sb.length() > 0) {
                    sb.append('.');
                }
                sb.append(new String(data, cursor + 1, len, StandardCharsets.UTF_8));
                cursor += 1 + len;
            }
            if (sb.length() == 0 || sb.charAt(sb.length() - 1) != '.') {
                sb.append('.');
            }
            nameEndPos = afterFirstLabelSet == -1 ? cursor : afterFirstLabelSet;
        }

        private static void writeShort(java.io.ByteArrayOutputStream out, int value) {
            out.write((value >> 8) & 0xFF);
            out.write(value & 0xFF);
        }

        private static void writeName(java.io.ByteArrayOutputStream out, String name) {
            for (String label : name.split("\\.")) {
                if (label.isEmpty()) {
                    continue;
                }
                byte[] bytes = label.getBytes(StandardCharsets.UTF_8);
                out.write(bytes.length);
                out.writeBytes(bytes);
            }
            out.write(0);
        }

        private static final class Record {
            String name;
            int type;
            int dnsClass;
            String ptrTarget;
            int srvPort;
            String srvTarget;
            byte[] rawTxt;
            byte[] rawA;
            byte[] rawAaaa;

            Map<String, String> txtEntries() {
                if (rawTxt == null) {
                    return Map.of();
                }
                Map<String, String> entries = new LinkedHashMap<>();
                int i = 0;
                while (i < rawTxt.length) {
                    int len = rawTxt[i] & 0xFF;
                    i++;
                    if (len == 0 || i + len > rawTxt.length) {
                        break;
                    }
                    String entry = new String(rawTxt, i, len, StandardCharsets.UTF_8);
                    i += len;
                    int eq = entry.indexOf('=');
                    if (eq >= 0) {
                        entries.put(entry.substring(0, eq), entry.substring(eq + 1));
                    } else if (!entry.isEmpty()) {
                        entries.put(entry, "");
                    }
                }
                return entries;
            }

            InetAddress ipv4Address() {
                try {
                    return rawA != null && rawA.length == 4 ? InetAddress.getByAddress(rawA) : null;
                } catch (java.net.UnknownHostException e) {
                    return null;
                }
            }

            InetAddress ipv6Address() {
                try {
                    return rawAaaa != null && rawAaaa.length == 16 ? InetAddress.getByAddress(rawAaaa) : null;
                } catch (java.net.UnknownHostException e) {
                    return null;
                }
            }
        }
    }
}
