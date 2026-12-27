package ir.sahabino.pcapanalyzer.transform.reader;
import java.time.Instant;

/** One classic-PCAP record. The original length is retained for truncation checks. */
public record RawPacket(byte[] bytes, int originalLength, Instant timestamp) {
    public int capturedLength() { return bytes.length; }
}
