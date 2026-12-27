package ir.sahabino.pcapanalyzer.transform.tcp;

import ir.sahabino.pcapanalyzer.transform.dissection.Endpoint;
import ir.sahabino.pcapanalyzer.transform.dissection.TransportSegment.Protocol;

/** Canonical TCP five-tuple, shared by both directions. */
public record FlowKey(Endpoint first, Endpoint second, Protocol protocol) {
    public static FlowKey of(Endpoint source, Endpoint destination) {
        return source.compareTo(destination) <= 0 ? new FlowKey(source, destination, Protocol.TCP)
                : new FlowKey(destination, source, Protocol.TCP);
    }

    public Direction directionOf(Endpoint source) {
        return first.equals(source) ? Direction.FIRST_TO_SECOND : Direction.SECOND_TO_FIRST;
    }

    public enum Direction {
        FIRST_TO_SECOND, SECOND_TO_FIRST;
        public Direction opposite() { return this == FIRST_TO_SECOND ? SECOND_TO_FIRST : FIRST_TO_SECOND; }
    }
}
