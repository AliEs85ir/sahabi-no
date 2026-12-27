package ir.sahabino.pcapanalyzer.transform.tcp;

import java.time.Instant;
import java.util.EnumMap;

import ir.sahabino.pcapanalyzer.transform.dissection.Endpoint;
import ir.sahabino.pcapanalyzer.transform.dissection.TransportSegment;
import ir.sahabino.pcapanalyzer.transform.tcp.FlowKey.Direction;

/** Mutable state for one generation of a TCP five-tuple. */
public final class TcpConnectionState {
    private final EnumMap<Direction, DirectionState> directions = new EnumMap<>(Direction.class);
    private Endpoint responder;
    private boolean roleConflicted;
    private Direction initiatingDirection;
    private long initialSynSequence;
    private Instant initialSynTime;
    private Instant matchingSynAckTime;
    private boolean retransmittedSyn;
    private boolean ambiguousHandshake;
    private boolean reset;
    private int finDirections;
    private long payloadBytes;

    public TcpConnectionState() {
        for (Direction direction : Direction.values()) directions.put(direction, new DirectionState());
    }

    public DirectionState direction(Direction direction) {
        return directions.get(direction);
    }

    public Endpoint responder() {
        return roleConflicted ? null : responder;
    }

    public long payloadBytes() {
        return payloadBytes;
    }

    public void addPayload(int bytes) {
        payloadBytes += bytes;
    }

    public boolean closed() {
        return reset || finDirections == 2;
    }

    public void markFin(Direction direction) {
        DirectionState state = directions.get(direction);
        if (!state.finSeen) {
            state.finSeen = true;
            finDirections++;
        }
    }

    private void proposeResponder(Endpoint endpoint) {
        if (responder == null) {
            responder = endpoint;
        } else if (!responder.equals(endpoint)) {
            roleConflicted = true;
        }
    }

    public boolean hasInitialSyn() { return initiatingDirection != null; }
    public Direction initiatingDirection() { return initiatingDirection; }
    public long initialSynSequence() { return initialSynSequence; }
    public Instant initialSynTime() { return initialSynTime; }
    public Instant matchingSynAckTime() { return matchingSynAckTime; }
    public boolean retransmittedSyn() { return retransmittedSyn; }
    public boolean ambiguousHandshake() { return ambiguousHandshake || roleConflicted; }

    public void observeHandshake(TransportSegment.Tcp packet, Direction direction, Instant timestamp) {
        if (packet.rst()) reset = true;
        if (!packet.syn()) return;
        if (!packet.ack()) {
            if (initiatingDirection == null) {
                initiatingDirection = direction;
                initialSynSequence = packet.sequenceNumber();
                initialSynTime = timestamp;
            } else if (initiatingDirection == direction && initialSynSequence == packet.sequenceNumber()) {
                if (matchingSynAckTime == null) {
                    retransmittedSyn = true;
                }
            } else {
                ambiguousHandshake = true;
                roleConflicted = true;
            }
            proposeResponder(packet.destination());
        } else {
            boolean matching = initiatingDirection != null && direction == initiatingDirection.opposite()
                    && packet.acknowledgmentNumber() == ((initialSynSequence + 1) & 0xffff_ffffL);
            if (initiatingDirection == null || matching) proposeResponder(packet.source());
            if (matching && matchingSynAckTime == null && !timestamp.isBefore(initialSynTime)) {
                matchingSynAckTime = timestamp;
            }
        }
        if (packet.payloadLength() > 0) ambiguousHandshake = true; // TCP Fast Open is outside the RTT model.
    }

    public static final class DirectionState {
        private final SequenceUnwrapper unwrapper = new SequenceUnwrapper();
        private final SequenceRangeSet ranges = new SequenceRangeSet();
        private boolean finSeen;

        public boolean observeSequence(long sequence, int length) {
            long start = unwrapper.unwrap(sequence);
            return ranges.add(start, start + length);
        }
    }
}
