package net.reini.sendspin.client.discovery;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

class MdnsServerDiscoveryTest {

    @Test
    void parsesServerPtrSrvTxtAAnswerIntoDiscoveredServer() throws Exception {
        String serviceType = MdnsServerDiscovery.SERVICE_TYPE;
        String instance = "Living Room." + serviceType;
        String host = "livingroom.local.";

        byte[] packet = buildResponse(serviceType, instance, host, 8927, "/sendspin", "Living Room");

        MdnsServerDiscovery.DnsMessage message = MdnsServerDiscovery.DnsMessage.parse(packet, packet.length);
        List<MdnsServerDiscovery.DiscoveredServer> servers = message.extractServers(serviceType, "/sendspin");

        assertEquals(1, servers.size());
        MdnsServerDiscovery.DiscoveredServer server = servers.get(0);
        assertEquals("Living Room", server.name());
        assertEquals(8927, server.port());
        assertEquals("/sendspin", server.path());
        assertEquals("ws://10.0.0.5:8927/sendspin", server.toUri().toString());
    }

    private static byte[] buildResponse(String serviceType, String instance, String host, int port,
            String path, String friendlyName) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeShort(out, 0); // transaction id
        writeShort(out, 0x8400); // flags: response, authoritative
        writeShort(out, 0); // qdcount
        writeShort(out, 4); // ancount: PTR, SRV, TXT, A
        writeShort(out, 0); // nscount
        writeShort(out, 0); // arcount

        // PTR serviceType -> instance
        writeName(out, serviceType);
        writeShort(out, 12); // TYPE PTR
        writeShort(out, 1); // CLASS IN
        writeInt(out, 120); // TTL
        ByteArrayOutputStream ptrRdata = new ByteArrayOutputStream();
        writeName(ptrRdata, instance);
        writeShort(out, ptrRdata.size());
        out.write(ptrRdata.toByteArray());

        // SRV instance -> host:port
        writeName(out, instance);
        writeShort(out, 33); // TYPE SRV
        writeShort(out, 1);
        writeInt(out, 120);
        ByteArrayOutputStream srvRdata = new ByteArrayOutputStream();
        writeShort(srvRdata, 0); // priority
        writeShort(srvRdata, 0); // weight
        writeShort(srvRdata, port);
        writeName(srvRdata, host);
        writeShort(out, srvRdata.size());
        out.write(srvRdata.toByteArray());

        // TXT instance -> path=..., name=...
        writeName(out, instance);
        writeShort(out, 16); // TYPE TXT
        writeShort(out, 1);
        writeInt(out, 120);
        ByteArrayOutputStream txtRdata = new ByteArrayOutputStream();
        writeTxtEntry(txtRdata, "path=" + path);
        writeTxtEntry(txtRdata, "name=" + friendlyName);
        writeShort(out, txtRdata.size());
        out.write(txtRdata.toByteArray());

        // A host -> 10.0.0.5
        writeName(out, host);
        writeShort(out, 1); // TYPE A
        writeShort(out, 1);
        writeInt(out, 120);
        byte[] addr = InetAddress.getByName("10.0.0.5").getAddress();
        writeShort(out, addr.length);
        out.write(addr);

        return out.toByteArray();
    }

    private static void writeTxtEntry(ByteArrayOutputStream out, String entry) {
        byte[] bytes = entry.getBytes(StandardCharsets.UTF_8);
        out.write(bytes.length);
        out.writeBytes(bytes);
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
}
