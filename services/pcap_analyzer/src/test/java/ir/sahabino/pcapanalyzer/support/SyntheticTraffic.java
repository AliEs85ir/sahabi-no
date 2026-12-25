package ir.sahabino.pcapanalyzer.support;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Builds the raw Ethernet, IP and transport headers the tests feed to the readers and the dissector.
 */
public final class SyntheticTraffic {

    public static final String CLIENT_IP = "192.168.10.24";
    public static final String SERVER_IP = "142.250.185.174";
    public static final int CLIENT_PORT = 54321;
    public static final int SERVER_PORT = 443;

    public static final String CLIENT_IPV6 = "2001:db8::1";
    public static final String SERVER_IPV6 = "2001:db8::2";

    public static final int TH_FIN = 0x01;
    public static final int TH_SYN = 0x02;
    public static final int TH_RST = 0x04;
    public static final int TH_PSH = 0x08;
    public static final int TH_ACK = 0x10;

    private static final byte[] DEVICE_MAC = {0x02, 0x02, 0x02, 0x02, 0x02, 0x02};
    private static final byte[] BROADCAST_MAC = {
            (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF
    };
    private static final int ETHERNET_HEADER_BYTES = 14;
    private static final int LINUX_SLL_HEADER_BYTES = 16;
    private static final int LINUX_SLL2_HEADER_BYTES = 20;
    private static final int ETHER_TYPE_IPV4 = 0x0800;
    private static final int ETHER_TYPE_ARP = 0x0806;
    private static final int ETHER_TYPE_IPV6 = 0x86DD;

    private SyntheticTraffic() {
    }

    /**
     * Builds one Ethernet + IPv4 + TCP frame.
     */
    public static byte[] tcpFrame(
            String sourceIp,
            String destinationIp,
            int sourcePort,
            int destinationPort,
            long sequenceNumber,
            long acknowledgmentNumber,
            int flags,
            int windowSize,
            byte[] payload) {
        return ethernetFrame(ETHER_TYPE_IPV4, ipv4Packet(
                sourceIp,
                destinationIp,
                6,
                tcpSegment(
                        sourcePort, destinationPort, sequenceNumber, acknowledgmentNumber, flags, windowSize, payload)));
    }

    /**
     * Builds one Ethernet + IPv4 + UDP frame.
     */
    public static byte[] udpFrame(
            String sourceIp, String destinationIp, int sourcePort, int destinationPort, byte[] payload) {
        return ethernetFrame(ETHER_TYPE_IPV4, ipv4Packet(
                sourceIp, destinationIp, 17, udpDatagram(sourcePort, destinationPort, payload)));
    }

    /**
     * Builds one Ethernet + IPv6 + TCP frame.
     */
    public static byte[] ipv6TcpFrame(
            String sourceIp,
            String destinationIp,
            int sourcePort,
            int destinationPort,
            long sequenceNumber,
            long acknowledgmentNumber,
            int flags,
            int windowSize,
            byte[] payload) {
        return ethernetFrame(ETHER_TYPE_IPV6, ipv6Packet(
                sourceIp,
                destinationIp,
                6,
                tcpSegment(
                        sourcePort, destinationPort, sequenceNumber, acknowledgmentNumber, flags, windowSize, payload)));
    }

    /**
     * Builds one bare IPv4 + TCP packet, as it appears in a raw-IP or LINKTYPE_IPV4 capture.
     */
    public static byte[] rawIpv4TcpPacket(
            String sourceIp,
            String destinationIp,
            int sourcePort,
            int destinationPort,
            long sequenceNumber,
            int flags,
            byte[] payload) {
        return ipv4Packet(
                sourceIp,
                destinationIp,
                6,
                tcpSegment(sourcePort, destinationPort, sequenceNumber, 0, flags, 65535, payload));
    }

    /**
     * Builds one bare IPv6 + TCP packet, as it appears in a LINKTYPE_IPV6 capture.
     */
    public static byte[] rawIpv6TcpPacket(
            String sourceIp,
            String destinationIp,
            int sourcePort,
            int destinationPort,
            long sequenceNumber,
            int flags,
            byte[] payload) {
        return ipv6Packet(
                sourceIp,
                destinationIp,
                6,
                tcpSegment(sourcePort, destinationPort, sequenceNumber, 0, flags, 65535, payload));
    }

    /**
     * Builds one Ethernet ARP frame, which is valid traffic but no flow.
     */
    public static byte[] arpFrame() {
        ByteBuffer frame = ByteBuffer.allocate(ETHERNET_HEADER_BYTES + 28);
        frame.put(BROADCAST_MAC);
        frame.put(DEVICE_MAC);
        frame.putShort((short) ETHER_TYPE_ARP);
        return frame.array();
    }

    /**
     * Wraps an IPv4 packet in the 16-byte Linux cooked header that {@code tcpdump -i any} writes with older libpcap.
     */
    public static byte[] linuxSllFrame(byte[] ipPacket) {
        ByteBuffer frame = ByteBuffer.allocate(LINUX_SLL_HEADER_BYTES + ipPacket.length);
        frame.putShort((short) 0); // packet type: PACKET_HOST
        frame.putShort((short) 1); // ARPHRD_ETHER
        frame.putShort((short) 6); // link-layer address length
        frame.put(DEVICE_MAC);
        frame.put(new byte[2]); // pad the 6-byte address to the fixed 8-byte field
        frame.putShort((short) ETHER_TYPE_IPV4);
        frame.put(ipPacket);
        return frame.array();
    }

    /**
     * Wraps an IPv4 packet in the 20-byte Linux cooked v2 header that libpcap 1.10 and newer write for
     * {@code tcpdump -i any}.
     */
    public static byte[] linuxSll2Frame(byte[] ipPacket) {
        ByteBuffer frame = ByteBuffer.allocate(LINUX_SLL2_HEADER_BYTES + ipPacket.length);
        frame.putShort((short) ETHER_TYPE_IPV4); // protocol comes first in SLL2
        frame.putShort((short) 0); // reserved
        frame.putInt(2); // interface index
        frame.putShort((short) 1); // ARPHRD_ETHER
        frame.put((byte) 0); // packet type: PACKET_HOST
        frame.put((byte) 6); // link-layer address length
        frame.put(DEVICE_MAC);
        frame.put(new byte[2]); // pad the 6-byte address to the fixed 8-byte field
        frame.put(ipPacket);
        return frame.array();
    }

    /**
     * Builds one Ethernet + IPv4 frame that carries ICMP, which is valid traffic but no flow.
     */
    public static byte[] icmpFrame() {
        return ethernetFrame(ETHER_TYPE_IPV4, ipv4Packet(CLIENT_IP, SERVER_IP, 1, new byte[8]));
    }

    /**
     * Builds a frame too short to hold any header.
     */
    public static byte[] malformedFrame() {
        return new byte[] {0x00, 0x01, 0x02};
    }

    /**
     * Builds a SYN, SYN-ACK and data exchange on one stream: RTT 0.05 s and a 100-byte payload.
     */
    public static List<TimedFrame> handshakeFrames() {
        return List.of(
                new TimedFrame(
                        1.0,
                        tcpFrame(
                                CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, 100, 0, TH_SYN, 65535, new byte[0])),
                new TimedFrame(
                        1.05,
                        tcpFrame(
                                SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, 300, 101, TH_SYN | TH_ACK, 65535,
                                new byte[0])),
                new TimedFrame(
                        1.1,
                        tcpFrame(
                                CLIENT_IP,
                                SERVER_IP,
                                CLIENT_PORT,
                                SERVER_PORT,
                                101,
                                301,
                                TH_ACK,
                                65535,
                                "x".repeat(100).getBytes(StandardCharsets.US_ASCII))));
    }

    private static byte[] tcpSegment(
            int sourcePort,
            int destinationPort,
            long sequenceNumber,
            long acknowledgmentNumber,
            int flags,
            int windowSize,
            byte[] payload) {
        ByteBuffer tcp = ByteBuffer.allocate(20 + payload.length);
        tcp.putShort((short) sourcePort);
        tcp.putShort((short) destinationPort);
        tcp.putInt((int) sequenceNumber);
        tcp.putInt((int) acknowledgmentNumber);
        tcp.put((byte) (5 << 4));
        tcp.put((byte) flags);
        tcp.putShort((short) windowSize);
        tcp.putShort((short) 0);
        tcp.putShort((short) 0);
        tcp.put(payload);
        return tcp.array();
    }

    private static byte[] udpDatagram(int sourcePort, int destinationPort, byte[] payload) {
        ByteBuffer udp = ByteBuffer.allocate(8 + payload.length);
        udp.putShort((short) sourcePort);
        udp.putShort((short) destinationPort);
        udp.putShort((short) (8 + payload.length));
        udp.putShort((short) 0);
        udp.put(payload);
        return udp.array();
    }

    private static byte[] ipv4Packet(String sourceIp, String destinationIp, int protocol, byte[] payload) {
        ByteBuffer ip = ByteBuffer.allocate(20 + payload.length);
        ip.put((byte) 0x45);
        ip.put((byte) 0);
        ip.putShort((short) (20 + payload.length));
        ip.putShort((short) 0);
        ip.putShort((short) 0);
        ip.put((byte) 64);
        ip.put((byte) protocol);
        ip.putShort((short) 0);
        ip.put(ipAddressBytes(sourceIp));
        ip.put(ipAddressBytes(destinationIp));
        ip.put(payload);
        return ip.array();
    }

    private static byte[] ipv6Packet(String sourceIp, String destinationIp, int protocol, byte[] payload) {
        ByteBuffer ip = ByteBuffer.allocate(40 + payload.length);
        ip.putInt(0x60000000);
        ip.putShort((short) payload.length);
        ip.put((byte) protocol);
        ip.put((byte) 64);
        ip.put(ipAddressBytes(sourceIp));
        ip.put(ipAddressBytes(destinationIp));
        ip.put(payload);
        return ip.array();
    }

    private static byte[] ethernetFrame(int etherType, byte[] payload) {
        ByteBuffer frame = ByteBuffer.allocate(ETHERNET_HEADER_BYTES + payload.length);
        frame.put(DEVICE_MAC);
        frame.put(DEVICE_MAC);
        frame.putShort((short) etherType);
        frame.put(payload);
        return frame.array();
    }

    private static byte[] ipAddressBytes(String ip) {
        try {
            return InetAddress.getByName(ip).getAddress();
        } catch (UnknownHostException exception) {
            throw new IllegalArgumentException("invalid test IP address: " + ip, exception);
        }
    }
}
