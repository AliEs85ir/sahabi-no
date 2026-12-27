package ir.sahabino.pcapanalyzer.transform.metrics;

import java.util.OptionalDouble;

/** Observed captured bytes and TCP/UDP payload, including repeated payload. */
public final class TrafficVolumeAccumulator {
    private long transferredBytes;
    private long payloadBytes;

    public void add(int capturedLength, int payloadLength) {
        transferredBytes += capturedLength;
        payloadBytes += payloadLength;
    }

    public long transferredBytes() { return transferredBytes; }
    public long payloadBytes() { return payloadBytes; }
    public OptionalDouble overheadRatio() {
        return transferredBytes == 0 ? OptionalDouble.empty()
                : OptionalDouble.of((double) (transferredBytes - payloadBytes) / transferredBytes);
    }
}
