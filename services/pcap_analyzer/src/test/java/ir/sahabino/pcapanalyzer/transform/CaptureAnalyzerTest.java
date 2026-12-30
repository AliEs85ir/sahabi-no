package ir.sahabino.pcapanalyzer.transform;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ir.sahabino.pcapanalyzer.config.AnalysisSettings;
import ir.sahabino.pcapanalyzer.config.AnalysisSettings.HandshakeRttPolicy;
import ir.sahabino.pcapanalyzer.config.AnalysisSettings.InvalidPacketPolicy;
import ir.sahabino.pcapanalyzer.support.SyntheticTraffic;
import ir.sahabino.pcapanalyzer.support.TestPcapFiles;
import ir.sahabino.pcapanalyzer.support.TimedFrame;
import ir.sahabino.pcapanalyzer.transform.parser.PacketParser;
import ir.sahabino.pcapanalyzer.transform.reader.CaptureReader;
import ir.sahabino.pcapanalyzer.transform.reader.RawPacket;

class CaptureAnalyzerTest {
    private static final String CLIENT = SyntheticTraffic.CLIENT_IP;
    private static final String SERVER = SyntheticTraffic.SERVER_IP;
    private static final int CLIENT_PORT = SyntheticTraffic.CLIENT_PORT;
    private static final int SERVER_PORT = SyntheticTraffic.SERVER_PORT;
    private static final int SYN = SyntheticTraffic.TH_SYN;
    private static final int ACK = SyntheticTraffic.TH_ACK;
    private static final int FIN = SyntheticTraffic.TH_FIN;
    private static final int RST = SyntheticTraffic.TH_RST;

    @TempDir
    Path directory;

    @Test
    void volumesAndEmptyCapture() throws IOException {
        CaptureMetrics empty = analyze(List.of());
        assertEquals(0, empty.transferredBytes());
        assertTrue(empty.overheadRatio().isEmpty());
        assertTrue(empty.handshakeRttAverage().isEmpty());

        var frames = List.of(frame(1, tcp(100, 0, ACK, 10)),
                frame(2, SyntheticTraffic.udpFrame(CLIENT, SERVER, CLIENT_PORT, 53, new byte[7])),
                frame(3, SyntheticTraffic.arpFrame()));
        CaptureMetrics metrics = analyze(frames);

        assertEquals(frames.stream().mapToInt(f -> f.bytes().length).sum(), metrics.transferredBytes());
        assertEquals(17, metrics.payloadBytes());
        assertEquals((double) (metrics.transferredBytes() - 17) / metrics.transferredBytes(),
                metrics.overheadRatio().orElseThrow(), 1e-12);
    }

    @Test
    void handshakePoliciesAndRepeatedSynAck() throws IOException {
        List<TimedFrame> frames = List.of(frame(1, tcp(100, 0, SYN, 0)), frame(1.02, tcp(100, 0, SYN, 0)),
                frame(1.05, reverse(300, 101, SYN | ACK, 0)), frame(1.06, reverse(300, 101, SYN | ACK, 0)));
        assertEquals(0.05, analyze(frames).handshakeRttAverage().orElseThrow(), 1e-9);
        assertTrue(analyze(frames, new AnalysisSettings(HandshakeRttPolicy.EXCLUDE_RETRANSMITTED,
                InvalidPacketPolicy.FAIL_CAPTURE)).handshakeRttAverage().isEmpty());
        assertEquals(2, analyze(frames).retransmissions());
        assertTrue(analyze(List.of(frame(1, tcp(100, 0, SYN, 0)),
                frame(2, reverse(300, 102, SYN | ACK, 0)))).handshakeRttAverage().isEmpty());
    }

    @Test
    void lateDuplicateSynDoesNotInvalidateAnAlreadyMatchedHandshake() throws IOException {
        List<TimedFrame> frames = List.of(
                frame(1, tcp(100, 0, SYN, 0)),
                frame(1.05, reverse(300, 101, SYN | ACK, 0)),
                frame(1.1, tcp(100, 0, SYN, 0)));
        CaptureMetrics metrics = analyze(frames, new AnalysisSettings(
                HandshakeRttPolicy.EXCLUDE_RETRANSMITTED, InvalidPacketPolicy.FAIL_CAPTURE));
        assertEquals(0.05, metrics.handshakeRttAverage().orElseThrow(), 1e-9);
        assertEquals(1, metrics.retransmissions());
    }

    @Test
    void reverseSynAfterMatchedHandshakeStartsAnIndependentConnection() throws IOException {
        List<TimedFrame> frames = List.of(
                frame(1, tcp(100, 0, SYN, 0)),
                frame(1.1, reverse(300, 101, SYN | ACK, 0)),
                frame(1.2, tcp(101, 301, ACK, 5)),
                frame(2, reverse(300, 0, SYN, 0)),
                frame(2.2, tcp(1000, 301, SYN | ACK, 0)),
                frame(2.3, reverse(301, 1001, ACK, 10)));
        CaptureMetrics metrics = analyze(frames);
        assertEquals(0, metrics.retransmissions());
        assertEquals(0.15, metrics.handshakeRttAverage().orElseThrow(), 1e-9);
        assertEquals(CLIENT_PORT, metrics.dominantServerPort().orElseThrow());
    }

    @Test
    void handshakeRejectsWrongAckAndNegativeTimeButRoleRemainsKnown() throws IOException {
        List<TimedFrame> frames = List.of(frame(2, tcp(100, 0, SYN, 0)),
                frame(2.1, reverse(300, 102, SYN | ACK, 0)),
                frame(1.9, reverse(300, 101, SYN | ACK, 0)),
                frame(2.2, reverse(300, 101, SYN | ACK, 0)),
                frame(2.3, reverse(301, 101, ACK, 10)));
        CaptureMetrics metrics = analyze(frames);
        assertEquals(0.2, metrics.handshakeRttAverage().orElseThrow(), 1e-9);
        assertEquals(SERVER_PORT, metrics.dominantServerPort().orElseThrow());
    }

    @Test
    void responderIsKnownEvenWhenHandshakeRttCannotBeMeasured() throws IOException {
        CaptureMetrics metrics = analyze(List.of(frame(1, tcp(100, 0, SYN, 0)),
                frame(2, tcp(101, 0, ACK, 8))));
        assertTrue(metrics.handshakeRttAverage().isEmpty());
        assertEquals(SERVER_PORT, metrics.dominantServerPort().orElseThrow());
    }

    @Test
    void sequenceOverlapAdjacencyOutOfOrderAndWraparound() throws IOException {
        List<TimedFrame> frames = List.of(frame(1, tcp(100, 0, ACK, 10)),
                frame(2, tcp(110, 0, ACK, 10)), // adjacent
                frame(3, tcp(105, 0, ACK, 10)), // partial overlap
                frame(4, tcp(90, 0, ACK, 10)), // out of order, adjacent
                frame(5, tcp(95, 0, ACK, 30)), // overlaps multiple ranges
                frame(6, tcp(125, 0, ACK, 0)), // pure ACK
                frame(7, reverse(0xffff_fffeL, 0, ACK, 4)),
                frame(8, reverse(0, 0, ACK, 2)));
        assertEquals(3, analyze(frames).retransmissions());
    }

    @Test
    void synFinZeroWindowAndResetAreCountedIndependently() throws IOException {
        List<TimedFrame> frames = List.of(
                frame(1, tcp(100, 0, SYN, 0)),
                frame(2, tcp(100, 0, SYN, 0)),
                frame(3, tcp(101, 0, FIN | ACK, 0)),
                frame(4, tcp(101, 0, FIN | ACK, 0)),
                frame(5, SyntheticTraffic.tcpFrame(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT,
                        102, 0, ACK, 0, new byte[0])),
                frame(6, SyntheticTraffic.tcpFrame(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT,
                        102, 0, ACK, 0, new byte[0])),
                frame(7, SyntheticTraffic.tcpFrame(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT,
                        102, 0, RST | ACK, 0, new byte[0])));
        CaptureMetrics metrics = analyze(frames);
        assertEquals(2, metrics.retransmissions());
        assertEquals(2, metrics.zeroWindowEvents());
        assertEquals(1, metrics.tcpResets());
    }

    @Test
    void dominantPortUsesResponderAcrossConnectionsAndTiesAreMissing() throws IOException {
        List<TimedFrame> frames = new ArrayList<>();
        frames.add(frame(1, tcp(1, 0, SYN, 0)));
        frames.add(frame(2, reverse(1, 2, SYN | ACK, 10)));
        frames.add(frame(3, tcp(2, 0, ACK, 10)));
        frames.add(frame(4, SyntheticTraffic.tcpFrame(CLIENT, SERVER, CLIENT_PORT + 1, SERVER_PORT,
                1, 0, SYN, 1, new byte[0])));
        frames.add(frame(5, SyntheticTraffic.tcpFrame(CLIENT, SERVER, CLIENT_PORT + 1, SERVER_PORT,
                2, 0, ACK, 1, new byte[20])));
        assertEquals(SERVER_PORT, analyze(frames).dominantServerPort().orElseThrow());
        assertTrue(analyze(List.of(frame(1, tcp(1, 0, ACK, 10)))).dominantServerPort().isEmpty());
        assertTrue(analyze(List.of(frame(1, tcp(1, 0, SYN, 0)), frame(2, tcp(2, 0, ACK, 10)),
                frame(3, SyntheticTraffic.tcpFrame(CLIENT, SERVER, CLIENT_PORT + 1, 80, 1, 0, SYN, 1, new byte[0])),
                frame(4, SyntheticTraffic.tcpFrame(CLIENT, SERVER, CLIENT_PORT + 1, 80, 2, 0, ACK, 1, new byte[10]))))
                .dominantServerPort().isEmpty());
    }

    @Test
    void rawSllSll2AndIpv6AreDecoded() throws IOException {
        byte[] raw = SyntheticTraffic.rawIpv4TcpPacket(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1, ACK, new byte[5]);
        assertEquals(5, analyze(List.of(frame(1, raw)), 101).payloadBytes());
        assertEquals(5, analyze(List.of(frame(1, raw)), 12).payloadBytes());
        assertEquals(5, analyze(List.of(frame(1, raw)), 228).payloadBytes());
        assertEquals(5, analyze(List.of(frame(1, SyntheticTraffic.linuxSllFrame(raw))), 113).payloadBytes());
        assertEquals(5, analyze(List.of(frame(1, SyntheticTraffic.linuxSll2Frame(raw))), 276).payloadBytes());
        byte[] ipv6 = SyntheticTraffic.rawIpv6TcpPacket(SyntheticTraffic.CLIENT_IPV6,
                SyntheticTraffic.SERVER_IPV6, CLIENT_PORT, SERVER_PORT, 1, ACK, new byte[5]);
        assertEquals(5, analyze(List.of(frame(1, ipv6)), 229).payloadBytes());
        byte[] withExtension = new byte[ipv6.length + 8];
        System.arraycopy(ipv6, 0, withExtension, 0, 40);
        System.arraycopy(ipv6, 40, withExtension, 48, ipv6.length - 40);
        withExtension[5] += 8;
        withExtension[6] = 0; // hop-by-hop extension
        withExtension[40] = 6; // TCP follows
        assertEquals(5, analyze(List.of(frame(1, withExtension)), 229).payloadBytes());
    }

    @Test
    void ethernetPaddingDoesNotInflatePayload() throws IOException {
        byte[] datagram = SyntheticTraffic.udpFrame(CLIENT, SERVER, CLIENT_PORT, 53, new byte[5]);
        byte[] padded = Arrays.copyOf(datagram, datagram.length + 20);
        CaptureMetrics metrics = analyze(List.of(frame(1, padded)));
        assertEquals(padded.length, metrics.transferredBytes());
        assertEquals(5, metrics.payloadBytes());
    }

    @Test
    void invalidPacketsFailOrReportIncompleteWithoutProducingMetrics() throws IOException {
        List<TimedFrame> frames = List.of(frame(1, tcp(1, 0, ACK, 10)), frame(2, SyntheticTraffic.malformedFrame()));
        assertThrows(CaptureFormatException.class, () -> analyze(frames));
        CaptureFormatException skipped = assertThrows(CaptureFormatException.class, () -> analyze(frames,
                new AnalysisSettings(HandshakeRttPolicy.FIRST_SYN, InvalidPacketPolicy.SKIP_PACKET)));
        assertTrue(skipped.getMessage().contains("1 packet(s) skipped"));
        Path truncated = directory.resolve("truncated.pcap");
        Files.write(truncated, TestPcapFiles.truncatedRecordPcapBytes());
        assertThrows(CaptureFormatException.class, () -> new CaptureAnalyzer().analyze(truncated));
    }

    @Test
    void eachFileHasIndependentState() throws IOException {
        CaptureAnalyzer analyzer = new CaptureAnalyzer();
        Path first = write(List.of(frame(1, tcp(100, 0, SYN, 0))), 1);
        Path second = directory.resolve("second.pcap");
        TestPcapFiles.writePcap(second, List.of(frame(2, tcp(100, 0, SYN, 0))));
        assertEquals(0, analyzer.analyze(first).retransmissions());
        assertEquals(0, analyzer.analyze(second).retransmissions());
    }

    @Test
    void resetEndsGenerationAndReverseSynDoesNotInventAnotherConnection() throws IOException {
        List<TimedFrame> resetReuse = List.of(frame(1, tcp(100, 0, SYN, 0)),
                frame(2, reverse(300, 101, SYN | ACK, 0)), frame(3, tcp(101, 0, RST, 0)),
                frame(4, tcp(100, 0, SYN, 0)), frame(5, reverse(400, 101, SYN | ACK, 0)));
        assertEquals(0, analyze(resetReuse).retransmissions());
        assertEquals(1, analyze(resetReuse).handshakeRttAverage().orElseThrow(), 1e-9);

        List<TimedFrame> reverseSyn = List.of(frame(1, tcp(100, 0, SYN, 0)),
                frame(1.1, reverse(300, 0, SYN, 0)), frame(1.2, reverse(300, 101, SYN | ACK, 0)),
                frame(1.3, tcp(101, 0, ACK, 10)));
        CaptureMetrics ambiguous = analyze(reverseSyn);
        assertTrue(ambiguous.handshakeRttAverage().isEmpty());
        assertTrue(ambiguous.dominantServerPort().isEmpty());
    }

    @Test
    void nanosecondRttNearCurrentUnixTimeRetainsPrecision() throws IOException {
        byte[] syn = SyntheticTraffic.rawIpv4TcpPacket(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT,
                100, SYN, new byte[0]);
        byte[] synAck = SyntheticTraffic.tcpFrame(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT,
                300, 101, SYN | ACK, 100, new byte[0]);
        Path file = directory.resolve("nanosecond.pcap");
        ByteBuffer bytes = ByteBuffer.allocate(24 + 16 + syn.length + 16 + synAck.length - 14)
                .order(ByteOrder.LITTLE_ENDIAN);
        bytes.putInt(0xa1b23c4d).putShort((short) 2).putShort((short) 4);
        bytes.putInt(0).putInt(0).putInt(65535).putInt(101);
        bytes.putInt(1_700_000_000).putInt(1).putInt(syn.length).putInt(syn.length).put(syn);
        byte[] rawSynAck = Arrays.copyOfRange(synAck, 14, synAck.length);
        bytes.putInt(1_700_000_000).putInt(2).putInt(rawSynAck.length).putInt(rawSynAck.length).put(rawSynAck);
        Files.write(file, bytes.array());
        assertEquals(1e-9, new CaptureAnalyzer().analyze(file).handshakeRttAverage().orElseThrow(), 1e-15);
    }

    @Test
    void injectedReaderIsClosedAndUsed() {
        boolean[] closed = {false};
        CaptureAnalyzer analyzer = new CaptureAnalyzer(AnalysisSettings.defaults(), new PacketParser(), path ->
                new CaptureReader() {
                    private boolean read;
                    @Override
                    public int linkType() { return 101; }
                    @Override
                    public RawPacket next() {
                        if (read) return null;
                        read = true;
                        byte[] packet = SyntheticTraffic.rawIpv4TcpPacket(CLIENT, SERVER, CLIENT_PORT,
                                SERVER_PORT, 1, ACK, new byte[5]);
                        return new RawPacket(packet, packet.length, Instant.EPOCH);
                    }
                    @Override
                    public void close() { closed[0] = true; }
                });
        assertEquals(5, analyzer.analyze(directory.resolve("unused.pcap")).payloadBytes());
        assertTrue(closed[0]);
    }

    @Test
    void ipTunnelDoesNotUseInnerTcpEndpoints() throws IOException {
        byte[] inner = SyntheticTraffic.rawIpv4TcpPacket(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT,
                1, ACK, new byte[5]);
        byte[] outer = Arrays.copyOf(inner, 20 + inner.length);
        outer[2] = (byte) ((outer.length >>> 8) & 255);
        outer[3] = (byte) (outer.length & 255);
        outer[9] = 4; // IP-in-IP, which is not an analyzed transport protocol.
        System.arraycopy(inner, 0, outer, 20, inner.length);
        CaptureMetrics metrics = analyze(List.of(frame(1, outer)), 101);
        assertEquals(outer.length, metrics.transferredBytes());
        assertEquals(0, metrics.payloadBytes());
        assertTrue(metrics.dominantServerPort().isEmpty());
    }

    @Test
    void tupleReuseStartsANewConnectionWithoutMixingSequenceRanges() throws IOException {
        List<TimedFrame> frames = List.of(frame(1, tcp(100, 0, SYN, 0)),
                frame(2, reverse(300, 101, SYN | ACK, 0)), frame(3, tcp(101, 0, ACK, 10)),
                frame(4, tcp(500, 0, SYN, 0)), frame(5, reverse(700, 501, SYN | ACK, 0)),
                frame(6, tcp(501, 0, ACK, 10)));
        CaptureMetrics metrics = analyze(frames);
        assertEquals(0, metrics.retransmissions());
        assertEquals(1, metrics.handshakeRttAverage().orElseThrow(), 1e-9);
        assertEquals(SERVER_PORT, metrics.dominantServerPort().orElseThrow());
    }

    @Test
    void fileOrderAndTimestampPrecisionArePreserved() throws IOException {
        List<TimedFrame> frames = List.of(frame(1, tcp(100, 0, SYN, 0)),
                frame(1.125, reverse(300, 101, SYN | ACK, 0)));
        Path bigEndian = directory.resolve("big.pcap");
        TestPcapFiles.writeBigEndianPcap(bigEndian, frames, 1);
        assertEquals(0.125, new CaptureAnalyzer().analyze(bigEndian).handshakeRttAverage().orElseThrow(), 1e-9);
        Path nanoseconds = directory.resolve("nano.pcap");
        TestPcapFiles.writeNanosecondPcap(nanoseconds, frames, 1);
        assertEquals(0.125, new CaptureAnalyzer().analyze(nanoseconds).handshakeRttAverage().orElseThrow(), 1e-9);
    }

    @Test
    void captureTruncationAndFragmentationAreRejected() throws IOException {
        byte[] full = tcp(1, 0, ACK, 5);
        Path file = write(List.of(frame(1, full)), 1);
        byte[] data = Files.readAllBytes(file);
        // First record's original length is at offset 36 in a classic PCAP.
        data[36]++;
        Files.write(file, data);
        assertThrows(CaptureFormatException.class, () -> new CaptureAnalyzer().analyze(file));

        byte[] fragment = tcp(1, 0, ACK, 5);
        fragment[14 + 6] = 0x20; // IPv4 more-fragments flag
        assertThrows(CaptureFormatException.class, () -> analyze(List.of(frame(1, fragment))));
    }

    private CaptureMetrics analyze(List<TimedFrame> frames) throws IOException { return analyze(frames, 1); }

    private CaptureMetrics analyze(List<TimedFrame> frames, int link) throws IOException {
        return new CaptureAnalyzer().analyze(write(frames, link));
    }

    private CaptureMetrics analyze(List<TimedFrame> frames, AnalysisSettings settings) throws IOException {
        return new CaptureAnalyzer(settings).analyze(write(frames, 1));
    }

    private Path write(List<TimedFrame> frames, int link) throws IOException {
        Path file = directory.resolve("capture.pcap");
        TestPcapFiles.writePcap(file, frames, link);
        return file;
    }

    private static TimedFrame frame(double time, byte[] bytes) { return new TimedFrame(time, bytes); }

    private static byte[] tcp(long sequence, long acknowledgment, int flags, int payload) {
        return SyntheticTraffic.tcpFrame(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT,
                sequence, acknowledgment, flags, 100, new byte[payload]);
    }

    private static byte[] reverse(long sequence, long acknowledgment, int flags, int payload) {
        return SyntheticTraffic.tcpFrame(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT,
                sequence, acknowledgment, flags, 100, new byte[payload]);
    }
}
