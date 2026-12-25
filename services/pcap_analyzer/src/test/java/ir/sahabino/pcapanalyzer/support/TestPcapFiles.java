package ir.sahabino.pcapanalyzer.support;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

/**
 * Writes synthetic classic PCAP fixtures for offline reader tests.
 */
public final class TestPcapFiles {

    public static final int ETHERNET_LINK_TYPE = 1;

    private static final int GLOBAL_HEADER_BYTES = 24;
    private static final int RECORD_HEADER_BYTES = 16;
    private static final int SNAPSHOT_LENGTH = 65535;
    private static final int MICROSECOND_MAGIC = 0xA1B2C3D4;
    private static final int NANOSECOND_MAGIC = 0xA1B23C4D;
    private static final double MICROSECOND_UNITS_PER_SECOND = 1_000_000.0;

    private TestPcapFiles() {
    }

    /**
     * Writes a little-endian classic pcap file of Ethernet frames.
     */
    public static void writePcap(Path path, List<TimedFrame> frames) throws IOException {
        writePcap(path, frames, ETHERNET_LINK_TYPE);
    }

    /**
     * Writes a little-endian classic pcap file with the given link type.
     */
    public static void writePcap(Path path, List<TimedFrame> frames, int linkType) throws IOException {
        writePcap(path, frames, linkType, ByteOrder.LITTLE_ENDIAN, MICROSECOND_MAGIC, MICROSECOND_UNITS_PER_SECOND);
    }

    /**
     * Writes a big-endian classic pcap file.
     */
    public static void writeBigEndianPcap(Path path, List<TimedFrame> frames, int linkType) throws IOException {
        writePcap(path, frames, linkType, ByteOrder.BIG_ENDIAN, MICROSECOND_MAGIC, MICROSECOND_UNITS_PER_SECOND);
    }

    /**
     * Writes a little-endian classic pcap file with nanosecond timestamps.
     */
    public static void writeNanosecondPcap(Path path, List<TimedFrame> frames, int linkType) throws IOException {
        writePcap(path, frames, linkType, ByteOrder.LITTLE_ENDIAN, NANOSECOND_MAGIC, 1_000_000_000.0);
    }

    /**
     * Builds a classic pcap file whose first record header is cut short.
     */
    public static byte[] truncatedRecordPcapBytes() {
        ByteBuffer buffer = ByteBuffer.allocate(GLOBAL_HEADER_BYTES + 3).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(MICROSECOND_MAGIC);
        buffer.putShort((short) 2);
        buffer.putShort((short) 4);
        buffer.putInt(0);
        buffer.putInt(0);
        buffer.putInt(SNAPSHOT_LENGTH);
        buffer.putInt(ETHERNET_LINK_TYPE);
        buffer.put(new byte[] {0, 0, 0});
        return buffer.array();
    }

    /**
     * Returns the lowercase SHA-256 hex digest of a file's content.
     */
    public static String sha256Hex(Path path) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(Files.readAllBytes(path)));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }

    private static void writePcap(
            Path path,
            List<TimedFrame> frames,
            int linkType,
            ByteOrder order,
            int magic,
            double timestampUnitsPerSecond)
            throws IOException {
        int totalBytes = GLOBAL_HEADER_BYTES
                + frames.stream().mapToInt(frame -> RECORD_HEADER_BYTES + frame.bytes().length).sum();
        ByteBuffer buffer = ByteBuffer.allocate(totalBytes).order(order);
        buffer.putInt(magic);
        buffer.putShort((short) 2);
        buffer.putShort((short) 4);
        buffer.putInt(0);
        buffer.putInt(0);
        buffer.putInt(SNAPSHOT_LENGTH);
        buffer.putInt(linkType);

        for (TimedFrame frame : frames) {
            long seconds = (long) frame.timestampSeconds();
            long fraction = Math.round((frame.timestampSeconds() - seconds) * timestampUnitsPerSecond);
            buffer.putInt((int) seconds);
            buffer.putInt((int) fraction);
            buffer.putInt(frame.bytes().length);
            buffer.putInt(frame.bytes().length);
            buffer.put(frame.bytes());
        }
        Files.write(path, buffer.array());
    }
}
