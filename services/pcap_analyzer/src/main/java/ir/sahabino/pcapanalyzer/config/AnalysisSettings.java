package ir.sahabino.pcapanalyzer.config;

import java.util.Objects;

/** Policies applied to every capture in this run. */
public record AnalysisSettings(HandshakeRttPolicy handshakeRttPolicy, InvalidPacketPolicy invalidPacketPolicy) {
    public AnalysisSettings {
        Objects.requireNonNull(handshakeRttPolicy);
        Objects.requireNonNull(invalidPacketPolicy);
    }

    public static AnalysisSettings defaults() {
        return new AnalysisSettings(HandshakeRttPolicy.FIRST_SYN, InvalidPacketPolicy.FAIL_CAPTURE);
    }

    public enum HandshakeRttPolicy { FIRST_SYN, EXCLUDE_RETRANSMITTED }
    public enum InvalidPacketPolicy { FAIL_CAPTURE, SKIP_PACKET }
}
