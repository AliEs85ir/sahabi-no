package ir.sahabino.pcapanalyzer.transform.metrics;

import java.util.OptionalDouble;
import java.time.Duration;

import ir.sahabino.pcapanalyzer.config.AnalysisSettings.HandshakeRttPolicy;
import ir.sahabino.pcapanalyzer.transform.tcp.TcpConnectionState;

/** One SYN to matching SYN-ACK elapsed sample per connection. */
public final class HandshakeRttAccumulator {
    private final HandshakeRttPolicy policy;
    private double sumSeconds;
    private int samples;

    public HandshakeRttAccumulator(HandshakeRttPolicy policy) {
        this.policy = policy;
    }

    public void complete(TcpConnectionState connection) {
        if (connection.initialSynTime() == null || connection.matchingSynAckTime() == null
                || connection.ambiguousHandshake()
                || (policy == HandshakeRttPolicy.EXCLUDE_RETRANSMITTED && connection.retransmittedSyn())) {
            return;
        }
        Duration elapsed = Duration.between(connection.initialSynTime(), connection.matchingSynAckTime());
        if (elapsed.isNegative()) return;
        sumSeconds += elapsed.getSeconds() + elapsed.getNano() / 1_000_000_000.0;
        samples++;
    }

    public OptionalDouble averageSeconds() {
        return samples == 0 ? OptionalDouble.empty() : OptionalDouble.of(sumSeconds / samples);
    }
}
