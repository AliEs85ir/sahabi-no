package ir.sahabino.pcapanalyzer.transform.reader;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;

import ir.sahabino.pcapanalyzer.transform.CaptureFormatException;

public final class PcapReader implements CaptureReader {
    private static final int GLOBAL_HEADER_BYTES = 24;
    private static final int RECORD_HEADER_BYTES = 16;
    private final InputStream input;
    private final ByteOrder order;
    private final long fractionUnits;
    private final long snapshotLength;
    private final int linkType;
    private long remainingBytes;

    public PcapReader(Path file) throws IOException {
        input = Files.newInputStream(file);
        try {
            remainingBytes = Files.size(file);
            byte[] header = input.readNBytes(GLOBAL_HEADER_BYTES);
            if (header.length != GLOBAL_HEADER_BYTES) throw new CaptureFormatException("incomplete PCAP global header");
            remainingBytes -= GLOBAL_HEADER_BYTES;

            int magic = ByteBuffer.wrap(header).getInt();
            if (magic == 0xa1b2c3d4 || magic == 0xa1b23c4d) order = ByteOrder.BIG_ENDIAN;
            else if (magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1) order = ByteOrder.LITTLE_ENDIAN;
            else throw new CaptureFormatException("unsupported PCAP magic");
            fractionUnits = (magic == 0xa1b23c4d || magic == 0x4d3cb2a1) ? 1_000_000_000L : 1_000_000L;

            ByteBuffer fields = ByteBuffer.wrap(header).order(order);
            fields.position(4);
            if (Short.toUnsignedInt(fields.getShort()) != 2 || Short.toUnsignedInt(fields.getShort()) != 4) {
                throw new CaptureFormatException("unsupported PCAP version");
            }
            fields.position(16);
            snapshotLength = Integer.toUnsignedLong(fields.getInt());
            if (snapshotLength == 0) throw new CaptureFormatException("invalid PCAP snapshot length");
            linkType = fields.getInt() & 0xffff;
        } catch (IOException | RuntimeException exception) {
            input.close();
            throw exception;
        }
    }

    @Override
    public int linkType() { return linkType; }

    @Override
    public RawPacket next() throws IOException {

        if (remainingBytes == 0) return null;
        if (remainingBytes < RECORD_HEADER_BYTES) throw new CaptureFormatException("incomplete PCAP record header");

        byte[] header = input.readNBytes(RECORD_HEADER_BYTES);
        if (header.length != RECORD_HEADER_BYTES) throw new CaptureFormatException("incomplete PCAP record header");
        remainingBytes -= RECORD_HEADER_BYTES;

        //-----------------------------< Record Fields >-----------------------------//

        ByteBuffer fields = ByteBuffer.wrap(header).order(order);
        long seconds = Integer.toUnsignedLong(fields.getInt());
        long fraction = Integer.toUnsignedLong(fields.getInt());
        long captured = Integer.toUnsignedLong(fields.getInt());
        long original = Integer.toUnsignedLong(fields.getInt());

        if (fraction >= fractionUnits    ||
            captured > snapshotLength    ||
            captured > original          ||
            captured > Integer.MAX_VALUE ||
            original > Integer.MAX_VALUE) {
            throw new CaptureFormatException("invalid PCAP record lengths or timestamp");
        }

        if (captured > remainingBytes) throw new CaptureFormatException("incomplete PCAP record body");

        //-----------------------------< Packet Body >-----------------------------//

        byte[] bytes = input.readNBytes((int) captured);
        if (bytes.length != captured) throw new CaptureFormatException("incomplete PCAP record body");
        remainingBytes -= captured;

        long nanoseconds = fractionUnits == 1_000_000L ? fraction * 1_000L : fraction;
        return new RawPacket(bytes, (int) original, Instant.ofEpochSecond(seconds, nanoseconds));
    }

    @Override
    public void close() throws IOException { input.close(); }
}
