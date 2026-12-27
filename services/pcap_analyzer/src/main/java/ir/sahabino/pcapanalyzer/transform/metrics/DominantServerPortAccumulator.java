package ir.sahabino.pcapanalyzer.transform.metrics;

import java.util.HashMap;
import java.util.Map;
import java.util.OptionalInt;

import ir.sahabino.pcapanalyzer.transform.tcp.TcpConnectionState;

/** Aggregates observed TCP payload by the known responder's port. */
public final class DominantServerPortAccumulator {
    private final Map<Integer, Long> payloadByPort = new HashMap<>();

    public void complete(TcpConnectionState connection) {
        if (connection.responder() != null && connection.payloadBytes() > 0) {
            payloadByPort.merge(connection.responder().port(), connection.payloadBytes(), Long::sum);
        }
    }

    public OptionalInt dominantPort() {
        long highest = 0;
        int winner = -1;
        boolean tie = false;
        for (var entry : payloadByPort.entrySet()) {
            if (entry.getValue() > highest) {
                highest = entry.getValue();
                winner = entry.getKey();
                tie = false;
            } else if (entry.getValue() == highest) tie = true;
        }
        return winner < 0 || tie ? OptionalInt.empty() : OptionalInt.of(winner);
    }
}
