package net.reini.sendspin.client.discovery;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A minimal, dependency-free mDNS/DNS-SD responder that advertises this client's Sendspin endpoint
 * as {@code _sendspin._tcp.local.}, per the Sendspin spec's "server-initiated connections"
 * discovery section: the client advertises its listening WebSocket endpoint and Sendspin servers
 * on the network discover and connect to it.
 *
 * <p>Responds to PTR/SRV/A/ANY queries for the service, and periodically re-announces
 * unsolicited, so servers that join the network later still discover the client.
 */
public final class MdnsAdvertiser implements AutoCloseable {

    public static final String SERVICE_TYPE = "_sendspin._tcp.local.";
    private static final String MDNS_ADDRESS_V4 = "224.0.0.251";
    private static final int MDNS_PORT = 5353;
    private static final long ANNOUNCE_INTERVAL_MILLIS = 60_000;

    private final String instanceName;
    private final String hostName;
    private final int port;
    private final String path;
    private final String friendlyName;
    private final InetAddress hostAddress;
    private final AtomicBoolean stopped = new AtomicBoolean();
    private Thread thread;
    private MulticastSocket socket;

    public MdnsAdvertiser(String friendlyName, int port, String path) throws IOException {
        this.friendlyName = friendlyName;
        this.port = port;
        this.path = path;
        this.instanceName = friendlyName + "." + SERVICE_TYPE;
        this.hostAddress = pickAddress();
        this.hostName = sanitizeHostLabel(friendlyName) + ".local.";
    }

    public void start() throws IOException {
        socket = new MulticastSocket(MDNS_PORT);
        socket.setSoTimeout(1000);
        InetAddress group = InetAddress.getByName(MDNS_ADDRESS_V4);
        joinOnAllInterfaces(socket, group);
        thread = new Thread(this::run, "sendspin-mdns-advertiser");
        thread.setDaemon(true);
        thread.start();
    }

    private void run() {
        try {
            announce();
        } catch (IOException ignored) {
            // best-effort initial announcement
        }
        long lastAnnounce = System.currentTimeMillis();
        byte[] buf = new byte[65535];
        while (!stopped.get()) {
            try {
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                socket.receive(packet);
                if (isQueryForService(packet)) {
                    announce();
                }
            } catch (SocketTimeoutException ignored) {
                // fall through to periodic announce check
            } catch (IOException e) {
                if (!stopped.get()) {
                    System.err.println("mDNS advertiser receive failed: " + e.getMessage());
                }
            }
            long now = System.currentTimeMillis();
            if (now - lastAnnounce >= ANNOUNCE_INTERVAL_MILLIS) {
                lastAnnounce = now;
                try {
                    announce();
                } catch (IOException ignored) {
                    // best-effort periodic announcement
                }
            }
        }
    }

    private boolean isQueryForService(DatagramPacket packet) {
        try {
            String text = new String(packet.getData(), 0, packet.getLength(), StandardCharsets.UTF_8);
            return text.contains(SERVICE_TYPE) || text.contains(instanceName);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private void announce() throws IOException {
        byte[] response = buildAnnouncement();
        InetAddress group = InetAddress.getByName(MDNS_ADDRESS_V4);
        socket.send(new DatagramPacket(response, response.length, new InetSocketAddress(group, MDNS_PORT)));
    }

    private byte[] buildAnnouncement() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeShort(out, 0); // transaction id
        writeShort(out, 0x8400); // flags: response, authoritative
        writeShort(out, 0); // qdcount
        writeShort(out, 4); // ancount: PTR, SRV, TXT, A
        writeShort(out, 0); // nscount
        writeShort(out, 0); // arcount

        writeName(out, SERVICE_TYPE);
        writeShort(out, 12); // PTR
        writeShort(out, 1); // IN
        writeInt(out, 120);
        ByteArrayOutputStream ptrData = new ByteArrayOutputStream();
        writeName(ptrData, instanceName);
        writeShort(out, ptrData.size());
        out.writeBytes(ptrData.toByteArray());

        writeName(out, instanceName);
        writeShort(out, 33); // SRV
        writeShort(out, 1);
        writeInt(out, 120);
        ByteArrayOutputStream srvData = new ByteArrayOutputStream();
        writeShort(srvData, 0); // priority
        writeShort(srvData, 0); // weight
        writeShort(srvData, port);
        writeName(srvData, hostName);
        writeShort(out, srvData.size());
        out.writeBytes(srvData.toByteArray());

        writeName(out, instanceName);
        writeShort(out, 16); // TXT
        writeShort(out, 1);
        writeInt(out, 120);
        byte[] txt = buildTxt();
        writeShort(out, txt.length);
        out.writeBytes(txt);

        writeName(out, hostName);
        writeShort(out, 1); // A
        writeShort(out, 1);
        writeInt(out, 120);
        writeShort(out, 4);
        out.writeBytes(hostAddress.getAddress());

        return out.toByteArray();
    }

    private byte[] buildTxt() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeTxtEntry(out, "path=" + path);
        writeTxtEntry(out, "name=" + friendlyName);
        return out.toByteArray();
    }

    private static void writeTxtEntry(ByteArrayOutputStream out, String entry) {
        byte[] bytes = entry.getBytes(StandardCharsets.UTF_8);
        out.write(bytes.length);
        out.writeBytes(bytes);
    }

    private static InetAddress pickAddress() throws IOException {
        Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
        while (interfaces.hasMoreElements()) {
            NetworkInterface netIf = interfaces.nextElement();
            if (!netIf.isUp() || netIf.isLoopback()) {
                continue;
            }
            Enumeration<InetAddress> addresses = netIf.getInetAddresses();
            while (addresses.hasMoreElements()) {
                InetAddress address = addresses.nextElement();
                if (address instanceof Inet4Address && !address.isLoopbackAddress()) {
                    return address;
                }
            }
        }
        try {
            return InetAddress.getLocalHost();
        } catch (UnknownHostException e) {
            throw new IOException("no non-loopback network address available to advertise", e);
        }
    }

    private static String sanitizeHostLabel(String name) {
        String sanitized = name.replaceAll("[^A-Za-z0-9-]", "-");
        return sanitized.isEmpty() ? "sendspin-client" : sanitized;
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
            // fall back silently; the socket may still send/receive on the default interface
        }
    }

    private static void writeShort(ByteArrayOutputStream out, int value) {
        out.write((value >> 8) & 0xFF);
        out.write(value & 0xFF);
    }

    private static void writeInt(ByteArrayOutputStream out, int value) {
        out.write((value >> 24) & 0xFF);
        out.write((value >> 16) & 0xFF);
        out.write((value >> 8) & 0xFF);
        out.write(value & 0xFF);
    }

    private static void writeName(ByteArrayOutputStream out, String name) {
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

    @Override
    public void close() {
        stopped.set(true);
        if (socket != null) {
            socket.close();
        }
    }
}
