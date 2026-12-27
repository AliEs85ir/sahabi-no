package ir.sahabino.pcapanalyzer.transform.reader;

/** One classic-PCAP record. The original length is retained for truncation checks. */
public record RawPacket(byte[] bytes, int originalLength, double timestampSeconds) {
    public int capturedLength() { return bytes.length; }
}
