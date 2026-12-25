package ir.sahabino.pcapanalyzer.transform.dissection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.pcap4j.packet.namednumber.DataLinkType;

import ir.sahabino.pcapanalyzer.support.SyntheticTraffic;

class Pcap4jFrameDissectorTest {

    private static final byte[] PAYLOAD = "payload".getBytes(StandardCharsets.US_ASCII);
    private static final double TIMESTAMP = 1.25;

    private final Pcap4jFrameDissector dissector = new Pcap4jFrameDissector();

    @Test
    void testEthernetTcpFrameBecomesATcpSegment() throws UnknownHostException {
        // Given
        Frame frame = frame(DataLinkType.EN10MB, SyntheticTraffic.tcpFrame(
                SyntheticTraffic.CLIENT_IP,
                SyntheticTraffic.SERVER_IP,
                SyntheticTraffic.CLIENT_PORT,
                SyntheticTraffic.SERVER_PORT,
                1000,
                2000,
                SyntheticTraffic.TH_SYN,
                65535,
                PAYLOAD));

        // When
        TransportSegment.Tcp segment = tcpOf(frame);

        // Then
        assertEquals(new Endpoint(addressOf(SyntheticTraffic.CLIENT_IP), SyntheticTraffic.CLIENT_PORT),
                segment.source());
        assertEquals(new Endpoint(addressOf(SyntheticTraffic.SERVER_IP), SyntheticTraffic.SERVER_PORT),
                segment.destination());
        assertEquals(1000, segment.sequenceNumber());
        assertEquals(PAYLOAD.length, segment.payloadLength());
        assertTrue(segment.syn());
        assertFalse(segment.ack());
        assertFalse(segment.rst());
        assertFalse(segment.windowIsZero());
    }

    @Test
    void testZeroWindowAndResetFlagsAreDetected() throws UnknownHostException {
        // Given
        Frame frame = frame(DataLinkType.EN10MB, SyntheticTraffic.tcpFrame(
                SyntheticTraffic.SERVER_IP,
                SyntheticTraffic.CLIENT_IP,
                SyntheticTraffic.SERVER_PORT,
                SyntheticTraffic.CLIENT_PORT,
                5,
                6,
                SyntheticTraffic.TH_RST | SyntheticTraffic.TH_ACK,
                0,
                new byte[0]));

        // When
        TransportSegment.Tcp segment = tcpOf(frame);

        // Then
        assertTrue(segment.windowIsZero());
        assertTrue(segment.rst());
        assertEquals(0, segment.payloadLength());
    }

    @Test
    void testEthernetUdpFrameBecomesAUdpDatagram() throws UnknownHostException {
        // Given
        Frame frame = frame(DataLinkType.EN10MB, SyntheticTraffic.udpFrame(
                SyntheticTraffic.CLIENT_IP,
                SyntheticTraffic.SERVER_IP,
                5353,
                53,
                PAYLOAD));

        // When
        FrameSample sample = dissect(frame);

        // Then
        TransportSegment.Udp datagram =
                assertInstanceOf(TransportSegment.Udp.class, ((FrameSample.Transport) sample).segment());
        assertEquals(5353, datagram.source().port());
        assertEquals(53, datagram.destination().port());
        assertEquals(PAYLOAD.length, datagram.payloadLength());
        assertEquals(frame.length(), sample.frameBytes());
    }

    @Test
    void testIpv6TcpFrameBecomesATcpSegment() throws UnknownHostException {
        // Given
        Frame frame = frame(DataLinkType.EN10MB, SyntheticTraffic.ipv6TcpFrame(
                SyntheticTraffic.CLIENT_IPV6,
                SyntheticTraffic.SERVER_IPV6,
                443,
                51515,
                7,
                8,
                SyntheticTraffic.TH_ACK,
                65535,
                new byte[0]));

        // When
        TransportSegment.Tcp segment = tcpOf(frame);

        // Then
        assertEquals(addressOf(SyntheticTraffic.CLIENT_IPV6), segment.source().address());
        assertEquals(addressOf(SyntheticTraffic.SERVER_IPV6), segment.destination().address());
    }

    @Test
    void testLinuxCookedV1FrameBecomesATcpSegment() {
        // Given
        Frame frame = frame(DataLinkType.LINUX_SLL, SyntheticTraffic.linuxSllFrame(SyntheticTraffic.rawIpv4TcpPacket(
                SyntheticTraffic.CLIENT_IP,
                SyntheticTraffic.SERVER_IP,
                SyntheticTraffic.CLIENT_PORT,
                SyntheticTraffic.SERVER_PORT,
                1,
                SyntheticTraffic.TH_ACK,
                PAYLOAD)));

        // When
        TransportSegment.Tcp segment = tcpOf(frame);

        // Then
        assertEquals(PAYLOAD.length, segment.payloadLength());
    }

    @Test
    void testRawIpLinkTypeIsDissected() {
        // Given
        Frame frame = frame(DataLinkType.RAW, SyntheticTraffic.rawIpv4TcpPacket(
                SyntheticTraffic.CLIENT_IP,
                SyntheticTraffic.SERVER_IP,
                SyntheticTraffic.CLIENT_PORT,
                SyntheticTraffic.SERVER_PORT,
                1,
                SyntheticTraffic.TH_ACK,
                PAYLOAD));

        // When
        TransportSegment.Tcp segment = tcpOf(frame);

        // Then
        assertEquals(PAYLOAD.length, segment.payloadLength());
    }

    @Test
    void testLinkTypeIpv4AndIpv6AreDissected() {
        // Given
        Frame ipv4Frame = frame(DataLinkType.getInstance(228), SyntheticTraffic.rawIpv4TcpPacket(
                SyntheticTraffic.CLIENT_IP,
                SyntheticTraffic.SERVER_IP,
                SyntheticTraffic.CLIENT_PORT,
                SyntheticTraffic.SERVER_PORT,
                1,
                SyntheticTraffic.TH_ACK,
                PAYLOAD));
        Frame ipv6Frame = frame(DataLinkType.getInstance(229), SyntheticTraffic.rawIpv6TcpPacket(
                SyntheticTraffic.CLIENT_IPV6,
                SyntheticTraffic.SERVER_IPV6,
                SyntheticTraffic.CLIENT_PORT,
                SyntheticTraffic.SERVER_PORT,
                1,
                SyntheticTraffic.TH_ACK,
                PAYLOAD));

        // When
        TransportSegment.Tcp ipv4Segment = tcpOf(ipv4Frame);
        TransportSegment.Tcp ipv6Segment = tcpOf(ipv6Frame);

        // Then
        assertEquals(PAYLOAD.length, ipv4Segment.payloadLength());
        assertEquals(PAYLOAD.length, ipv6Segment.payloadLength());
    }

    @Test
    void testNonIpTrafficKeepsItsFrameBytesOnly() {
        // Given
        Frame arpFrame = frame(DataLinkType.EN10MB, SyntheticTraffic.arpFrame());

        // When
        FrameSample sample = dissect(arpFrame);

        // Then
        assertEquals(arpFrame.length(), assertInstanceOf(FrameSample.Unrelated.class, sample).frameBytes());
    }

    @Test
    void testIpTrafficWithoutTcpOrUdpKeepsItsFrameBytesOnly() {
        // Given
        Frame icmpFrame = frame(DataLinkType.EN10MB, SyntheticTraffic.icmpFrame());

        // When
        FrameSample sample = dissect(icmpFrame);

        // Then
        assertEquals(icmpFrame.length(), assertInstanceOf(FrameSample.Unrelated.class, sample).frameBytes());
    }

    @Test
    void testUndissectableFrameIsReportedAsMalformed() {
        // Given
        Frame brokenFrame = frame(DataLinkType.EN10MB, SyntheticTraffic.malformedFrame());

        // When
        FrameSample sample = dissect(brokenFrame);

        // Then
        assertSame(FrameSample.Malformed.INSTANCE, sample);
        assertEquals(0, sample.frameBytes());
    }

    private TransportSegment.Tcp tcpOf(Frame frame) {
        FrameSample sample = dissect(frame);
        return assertInstanceOf(
                TransportSegment.Tcp.class, assertInstanceOf(FrameSample.Transport.class, sample).segment());
    }

    private static Frame frame(DataLinkType linkType, byte[] bytes) {
        return new Frame(bytes, linkType);
    }

    private FrameSample dissect(Frame frame) {
        return dissector.dissect(frame.bytes(), frame.linkType(), TIMESTAMP);
    }

    private record Frame(byte[] bytes, DataLinkType linkType) {
        int length() {
            return bytes.length;
        }
    }

    private static InetAddress addressOf(String ip) throws UnknownHostException {
        return InetAddress.getByName(ip);
    }
}
