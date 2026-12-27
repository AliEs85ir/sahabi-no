package ir.sahabino.pcapanalyzer.transform.tcp;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Consumer;

import ir.sahabino.pcapanalyzer.transform.dissection.TransportSegment;
import ir.sahabino.pcapanalyzer.transform.tcp.FlowKey.Direction;

/** Owns active generations; a new initial SYN can replace a completed or reused tuple. */
public final class TcpConnectionTracker {
    private final Map<FlowKey, TcpConnectionState> active = new HashMap<>();
    private final Consumer<TcpConnectionState> onCompleted;

    public TcpConnectionTracker(Consumer<TcpConnectionState> onCompleted) {
        this.onCompleted = onCompleted;
    }

    public Observation observe(TransportSegment.Tcp packet, Instant timestamp) {
        FlowKey key = FlowKey.of(packet.source(), packet.destination());
        Direction direction = key.directionOf(packet.source());
        TcpConnectionState connection = active.get(key);
        if (connection == null || startsNewGeneration(connection, packet, direction)) {
            if (connection != null) onCompleted.accept(connection);
            connection = new TcpConnectionState();
            active.put(key, connection);
        }
        connection.observeHandshake(packet, direction, timestamp);
        return new Observation(connection, direction);
    }

    private static boolean startsNewGeneration(TcpConnectionState current, TransportSegment.Tcp packet,
            Direction direction) {
        if (!packet.syn() || packet.ack()) {
            return false;
        }
        if (!current.hasInitialSyn() || current.closed()) {
            return true;
        }
        // A reverse SYN is ambiguous until the earlier handshake has a matching SYN-ACK.
        if (current.initiatingDirection() != direction) {
            return current.matchingSynAckTime() != null;
        }
        return current.initialSynSequence() != packet.sequenceNumber();
    }

    public void finish() {
        active.values().forEach(onCompleted);
        active.clear();
    }

    public record Observation(TcpConnectionState connection, Direction direction) {}
}
