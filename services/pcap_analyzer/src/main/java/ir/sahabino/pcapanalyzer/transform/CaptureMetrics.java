package ir.sahabino.pcapanalyzer.transform;

import java.util.OptionalDouble;
import java.util.OptionalInt;

/** Complete measurements of one capture. Missing measurements are explicit. */
public record CaptureMetrics(
        OptionalDouble handshakeRttAverage,
        int retransmissions,
        int zeroWindowEvents,
        int tcpResets,
        long transferredBytes,
        long payloadBytes,
        OptionalDouble overheadRatio,
        OptionalInt dominantServerPort) {

}
