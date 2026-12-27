package ir.sahabino.pcapanalyzer.transform.metrics;

import java.util.OptionalDouble;

import ir.sahabino.pcapanalyzer.config.AnalysisSettings.HandshakeRttPolicy;
import ir.sahabino.pcapanalyzer.transform.dissection.TransportSegment;
import ir.sahabino.pcapanalyzer.transform.tcp.FlowKey.Direction;
import ir.sahabino.pcapanalyzer.transform.tcp.TcpConnectionState;

/** One SYN to matching SYN-ACK elapsed sample per connection. */
public final class HandshakeRttAccumulator {
    private static final long SEQUENCE_MASK = 0xffff_ffffL;
    private final HandshakeRttPolicy policy;
    private double sumSeconds;
    private int samples;

    public HandshakeRttAccumulator(HandshakeRttPolicy policy) { this.policy = policy; }

    public void observe(TransportSegment.Tcp packet, TcpConnectionState connection, Direction direction,
            double timestampSeconds) {
        if (packet.syn() && !packet.ack()) {
            if (!connection.hasInitialSyn()) {
                connection.startHandshake(direction, packet.sequenceNumber(), timestampSeconds);
            } else {
                connection.markRetransmittedSyn();
            }
            connection.proposeResponder(packet.destination());
            if (packet.payloadLength() > 0) connection.markAmbiguousHandshake(); // unsupported TCP Fast Open
        } else if (packet.syn() && packet.ack()) {
            boolean matching = connection.hasInitialSyn()
                    && direction == connection.initiatingDirection().opposite()
                    && packet.acknowledgmentNumber() == ((connection.initialSynSequence() + 1) & SEQUENCE_MASK);
            if (!connection.hasInitialSyn() || matching) connection.proposeResponder(packet.source());
            if (packet.payloadLength() > 0) connection.markAmbiguousHandshake();
            if (!matching || connection.rttRecorded()) return;
            double elapsed = timestampSeconds - connection.initialSynTime();
            if (elapsed < 0 || connection.ambiguousHandshake()
                    || (policy == HandshakeRttPolicy.EXCLUDE_RETRANSMITTED && connection.retransmittedSyn())) return;
            connection.recordRtt();
            sumSeconds += elapsed;
            samples++;
        }
    }

    public OptionalDouble averageSeconds() {
        return samples == 0 ? OptionalDouble.empty() : OptionalDouble.of(sumSeconds / samples);
    }
}
