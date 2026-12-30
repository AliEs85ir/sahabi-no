package ir.sahabino.pcapanalyzer.transform.reader;
import java.time.Instant;

public record RawPacket(byte[] bytes, int originalLength, Instant timestamp) {
    public int capturedLength() { return bytes.length; }
}
