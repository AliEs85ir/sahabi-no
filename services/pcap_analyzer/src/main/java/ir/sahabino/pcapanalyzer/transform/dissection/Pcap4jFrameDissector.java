package ir.sahabino.pcapanalyzer.transform.dissection;

import java.net.InetAddress;
import java.time.Instant;

import org.pcap4j.packet.IllegalRawDataException;
import org.pcap4j.packet.IllegalPacket;
import org.pcap4j.packet.IpPacket;
import org.pcap4j.packet.IpSelector;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.factory.PacketFactories;
import org.pcap4j.packet.namednumber.DataLinkType;

import ir.sahabino.pcapanalyzer.transform.CaptureFormatException;

/** Uses Pcap4J to decode frames and selects the fields needed by the metrics. */
public final class Pcap4jFrameDissector {

    private static final int UDP_HEADER_BYTES = 8;
    private static final int DLT_IPV4 = 228;
    private static final int DLT_IPV6 = 229;
    private static final int LINKTYPE_RAW = 101;

    public void checkLinkType(DataLinkType type) {
        if (!DataLinkType.EN10MB.equals(type) && !DataLinkType.LINUX_SLL.equals(type)
                && !DataLinkType.RAW.equals(type) && !isDirectIp(type)) {
            throw new CaptureFormatException("unsupported Pcap4J data link type: " + type);
        }
    }

    public FrameSample dissect(byte[] frame, DataLinkType linkType, double timestampSeconds) {
        long seconds = (long) timestampSeconds;
        return dissect(frame, linkType, Instant.ofEpochSecond(seconds,
                Math.round((timestampSeconds - seconds) * 1_000_000_000L)), -1);
    }

    public FrameSample dissect(byte[] frame, DataLinkType linkType, Instant timestamp, int validatedPayloadLength) {
        try {
            Packet packet = isDirectIp(linkType)
                    ? IpSelector.newPacket(frame, 0, frame.length)
                    : PacketFactories.getFactory(Packet.class, DataLinkType.class)
                            .newInstance(frame, 0, frame.length, linkType);
            if (packet instanceof IllegalPacket) {
                return FrameSample.Malformed.INSTANCE;
            }

            IpPacket ip = packet.get(IpV4Packet.class);
            if (ip == null) {
                ip = packet.get(IpV6Packet.class);
            }
            return ip == null
                    ? new FrameSample.Unrelated(frame.length)
                    : sampleOf(packet, ip, frame.length, timestamp, validatedPayloadLength);
        } catch (IllegalRawDataException | IndexOutOfBoundsException | IllegalArgumentException exception) {
            return FrameSample.Malformed.INSTANCE;
        }
    }

    private static boolean isDirectIp(DataLinkType type) {
        return type.value() == DLT_IPV4 || type.value() == DLT_IPV6 || type.value() == LINKTYPE_RAW
                || DataLinkType.RAW.equals(type);
    }

    private FrameSample sampleOf(Packet packet, IpPacket ipPacket, int frameBytes, Instant timestamp,
            int validatedPayloadLength) {
        int internetPayloadBytes = internetPayloadBytes(ipPacket);
        int capturedTransportBytes = frameBytes;
        for (Packet layer : packet) {
            capturedTransportBytes -= layer.getHeader().length();
            if (layer == ipPacket) {
                break;
            }
        }

        TcpPacket tcpPacket = ipPacket.get(TcpPacket.class);
        if (tcpPacket != null) {
            int payloadBytes = validatedPayloadLength >= 0 ? validatedPayloadLength
                    : payloadBytes(internetPayloadBytes - tcpPacket.getHeader().length(), capturedTransportBytes - tcpPacket.getHeader().length());
            return new FrameSample.Transport(
                    frameBytes, timestamp, tcpSegment(ipPacket, tcpPacket, payloadBytes));
        }

        UdpPacket udpPacket = ipPacket.get(UdpPacket.class);
        if (udpPacket != null) {
            int declaredDatagramBytes = udpPacket.getHeader().getLengthAsInt();
            int datagramBytes = declaredDatagramBytes >= UDP_HEADER_BYTES && declaredDatagramBytes <= internetPayloadBytes
                    ? declaredDatagramBytes
                    : internetPayloadBytes;
            int payloadBytes = validatedPayloadLength >= 0 ? validatedPayloadLength
                    : payloadBytes(datagramBytes - UDP_HEADER_BYTES, capturedTransportBytes - UDP_HEADER_BYTES);
            return new FrameSample.Transport(
                    frameBytes, timestamp, udpSegment(ipPacket, udpPacket, payloadBytes));
        }

        return new FrameSample.Unrelated(frameBytes);
    }

    private TransportSegment tcpSegment(IpPacket ipPacket, TcpPacket tcpPacket, int payloadBytes) {
        TcpPacket.TcpHeader header = tcpPacket.getHeader();
        return new TransportSegment.Tcp(
                endpoint(ipPacket.getHeader().getSrcAddr(), header.getSrcPort().valueAsInt()),
                endpoint(ipPacket.getHeader().getDstAddr(), header.getDstPort().valueAsInt()),
                payloadBytes,
                Integer.toUnsignedLong(header.getSequenceNumber()),
                header.getSyn(),
                header.getAck(),
                header.getRst(),
                header.getWindowAsInt() == 0,
                header.getFin(),
                Integer.toUnsignedLong(header.getAcknowledgmentNumber()));
    }

    private TransportSegment udpSegment(IpPacket ipPacket, UdpPacket udpPacket, int payloadBytes) {
        UdpPacket.UdpHeader header = udpPacket.getHeader();
        return new TransportSegment.Udp(
                endpoint(ipPacket.getHeader().getSrcAddr(), header.getSrcPort().valueAsInt()),
                endpoint(ipPacket.getHeader().getDstAddr(), header.getDstPort().valueAsInt()),
                payloadBytes);
    }

    /**
     * Returns the bytes the IP header says follow it, from the length fields rather than from what was parsed.
     */
    private static int internetPayloadBytes(IpPacket ipPacket) {
        if (ipPacket instanceof IpV4Packet ipv4Packet) {
            int totalBytes = ipv4Packet.getHeader().getTotalLengthAsInt();
            int headerBytes = ipv4Packet.getHeader().getIhlAsInt() * Integer.BYTES;
            if (totalBytes > 0 && totalBytes >= headerBytes) {
                return totalBytes - headerBytes;
            }
        } else if (ipPacket instanceof IpV6Packet ipv6Packet) {
            return ipv6Packet.getHeader().getPayloadLengthAsInt();
        }
        Packet parsedPayload = ipPacket.getPayload();
        return parsedPayload == null ? 0 : parsedPayload.length();
    }

    /**
     * Returns the payload the transport layer declares, bounded by the bytes that were actually captured.
     */
    private static int payloadBytes(int declaredBytes, int capturedBytes) {
        return Math.max(0, Math.min(declaredBytes, capturedBytes));
    }

    private static Endpoint endpoint(InetAddress address, int port) {
        return new Endpoint(address, port);
    }
}
