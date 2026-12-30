package ir.sahabino.pcapanalyzer.transform;

import java.util.OptionalDouble;
import java.util.OptionalInt;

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
