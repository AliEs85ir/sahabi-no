package ir.sahabino.pcapanalyzer.transform.parser;

import java.util.Arrays;

import org.pcap4j.packet.namednumber.DataLinkType;

import ir.sahabino.pcapanalyzer.transform.CaptureFormatException;
import ir.sahabino.pcapanalyzer.transform.dissection.FrameSample;
import ir.sahabino.pcapanalyzer.transform.dissection.Pcap4jFrameDissector;
import ir.sahabino.pcapanalyzer.transform.reader.RawPacket;

public final class PacketParser {
    private static final int ETHERNET = 1, RAW = 101, LEGACY_RAW = 12, SLL = 113, SLL2 = 276;
    private static final int IPV4_LINK_TYPE = 228, IPV6_LINK_TYPE = 229;
    private final Pcap4jFrameDissector dissector = new Pcap4jFrameDissector();

    private enum EtherType {
        IPV4, IPV6, CUSTOMER_VLAN, SERVICE_VLAN, OTHER;

        static EtherType fromValue(int value) {
            return switch (value) {
                case 0x0800 -> IPV4;
                case 0x86dd -> IPV6;
                case 0x8100 -> CUSTOMER_VLAN;
                case 0x88a8 -> SERVICE_VLAN;
                default -> OTHER;
            };
        }

        boolean isVlan() {
            return this == CUSTOMER_VLAN || this == SERVICE_VLAN;
        }

        boolean isIp() {
            return this == IPV4 || this == IPV6;
        }
    }

    public void checkLinkType(int linkType) {
        if (linkType != ETHERNET && linkType != RAW && linkType != LEGACY_RAW && linkType != SLL
                && linkType != SLL2 && linkType != IPV4_LINK_TYPE && linkType != IPV6_LINK_TYPE) {
            throw new CaptureFormatException("unsupported PCAP link type: " + linkType);
        }
    }

    public FrameSample parse(RawPacket raw, int linkType) {
        byte[] frame = raw.bytes();
        if (raw.capturedLength() < raw.originalLength()) throw new IllegalArgumentException("capture-truncated packet");

        int offsetForIp;
        EtherType etherType;
        switch (linkType) {
            case ETHERNET -> {
                require(frame, 0, 14);
                offsetForIp = 14;
                etherType = EtherType.fromValue(word(frame, 12));
                while (etherType.isVlan()) {
                    require(frame, offsetForIp, 4);
                    etherType = EtherType.fromValue(word(frame, offsetForIp + 2));
                    offsetForIp += 4;
                }
            }
            case SLL -> {
                require(frame, 0, 16);
                offsetForIp = 16;
                etherType = EtherType.fromValue(word(frame, 14));
            }
            case SLL2 -> {
                require(frame, 0, 20);
                offsetForIp = 20;
                etherType = EtherType.fromValue(word(frame, 0));
            }
            case IPV4_LINK_TYPE -> { offsetForIp = 0; etherType = EtherType.IPV4; }
            case IPV6_LINK_TYPE -> { offsetForIp = 0; etherType = EtherType.IPV6; }
            case RAW, LEGACY_RAW -> {
                require(frame, 0, 1);
                offsetForIp = 0;
                etherType = switch ((frame[0] >>> 4) & 15) {
                    case 4 -> EtherType.IPV4;
                    case 6 -> EtherType.IPV6;
                    default -> throw new IllegalArgumentException("invalid raw IP version");
                };
            }
            default -> throw new CaptureFormatException("unsupported PCAP link type: " + linkType);
        }

        if (!etherType.isIp()) return new FrameSample.Unrelated(frame.length);
        int validatedPayloadLength = validateIp(frame, offsetForIp, etherType == EtherType.IPV4);
        // Outer IP protocols other than TCP/UDP are unrelated traffic, even if a tunnel contains TCP.
        if (validatedPayloadLength < 0) return new FrameSample.Unrelated(frame.length);

        // SLL2 is not decoded by the pinned Pcap4J version. Its fixed header is checked above.
        byte[] decoded = linkType == SLL2 ? Arrays.copyOfRange(frame, offsetForIp, frame.length) : frame;
        int decoderType = linkType == SLL2
                ? (etherType == EtherType.IPV4 ? IPV4_LINK_TYPE : IPV6_LINK_TYPE) : linkType;
        FrameSample sample = dissector.dissect(decoded, DataLinkType.getInstance(decoderType),
                raw.timestamp(), validatedPayloadLength);

        if (validatedPayloadLength >= 0 && !(sample instanceof FrameSample.Transport)) {
            throw new IllegalArgumentException("undecodable transport segment");
        }
        if (sample instanceof FrameSample.Transport transport) {
            return new FrameSample.Transport(frame.length, transport.timestamp(), transport.segment());
        }
        return new FrameSample.Unrelated(frame.length);
    }

    private static int validateIp(byte[] frame, int offset, boolean ipv4) {
        if (ipv4) {
            require(frame, offset, 20);
            if ((frame[offset] >>> 4 & 15) != 4) throw new IllegalArgumentException("invalid IPv4 version");

            int header = (frame[offset] & 15) * 4;
            int total = word(frame, offset + 2);
            if (header < 20 || total < header) throw new IllegalArgumentException("invalid IPv4 length");
            require(frame, offset, total);
            int fragments = word(frame, offset + 6);
            if ((fragments & 0x3fff) != 0) throw new IllegalArgumentException("fragmented IPv4 packet");
            return validateTransport(frame, offset + header, total - header, frame[offset + 9] & 255);
        } else {
            require(frame, offset, 40);
            if ((frame[offset] >>> 4 & 15) != 6) throw new IllegalArgumentException("invalid IPv6 version");

            int payload = word(frame, offset + 4);
            require(frame, offset, 40 + payload);
            int protocol = frame[offset + 6] & 255;
            int transport = offset + 40;
            int remaining = payload;
            while (protocol == 0 || protocol == 43 || protocol == 60 || protocol == 44 || protocol == 51) {
                require(frame, transport, 2);
                if (protocol == 44) {
                    if (remaining < 8) throw new IllegalArgumentException("invalid IPv6 fragment header");
                    int fragmentField = word(frame, transport + 2);
                    if ((fragmentField & 0xfff9) != 0) throw new IllegalArgumentException("fragmented IPv6 packet");
                    protocol = frame[transport] & 255;
                    transport += 8;
                    remaining -= 8;
                    continue;
                }

                int extension = protocol == 51 ? (frame[transport + 1] & 255) * 4 + 8
                        : (frame[transport + 1] & 255) * 8 + 8;
                if (extension > remaining) throw new IllegalArgumentException("invalid IPv6 extension");
                protocol = frame[transport] & 255;
                transport += extension;
                remaining -= extension;
            }
            return validateTransport(frame, transport, remaining, protocol);
        }
    }

    private static int validateTransport(byte[] frame, int offset, int length, int protocol) {
        if (protocol == 6) {
            if (length < 20) throw new IllegalArgumentException("short TCP segment");
            require(frame, offset, 20);
            int header = ((frame[offset + 12] >>> 4) & 15) * 4;
            if (header < 20 || header > length) throw new IllegalArgumentException("invalid TCP header length");
            require(frame, offset, header);
            return length - header;
        } else if (protocol == 17) {
            if (length < 8) throw new IllegalArgumentException("short UDP datagram");
            require(frame, offset, 8);
            int datagram = word(frame, offset + 4);
            if (datagram < 8 || datagram > length) throw new IllegalArgumentException("invalid UDP length");
            return datagram - 8;
        }
        return -1;
    }

    private static int word(byte[] bytes, int offset) {
        return Byte.toUnsignedInt(bytes[offset]) << 8 | Byte.toUnsignedInt(bytes[offset + 1]);
    }

    private static void require(byte[] bytes, int offset, int length) {
        if (offset < 0 || length < 0 || offset > bytes.length - length) {
            throw new IllegalArgumentException("truncated packet header or body");
        }
    }
}
