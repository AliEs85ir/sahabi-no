package ir.sahabino.pcapanalyzer.transform.tcp;

import java.util.EnumMap;

import ir.sahabino.pcapanalyzer.transform.dissection.Endpoint;
import ir.sahabino.pcapanalyzer.transform.tcp.FlowKey.Direction;

/** Mutable state for one generation of a TCP five-tuple. */
public final class TcpConnectionState {
    private final EnumMap<Direction, DirectionState> directions = new EnumMap<>(Direction.class);
    private Endpoint responder;
    private boolean roleConflicted;
    private Direction initiatingDirection;
    private long initialSynSequence;
    private double initialSynTime;
    private boolean retransmittedSyn;
    private boolean ambiguousHandshake;
    private boolean rttRecorded;
    private int finDirections;
    private long payloadBytes;

    public TcpConnectionState() {
        for (Direction direction : Direction.values()) directions.put(direction, new DirectionState());
    }

    public DirectionState direction(Direction direction) { return directions.get(direction); }
    public Endpoint responder() { return roleConflicted ? null : responder; }
    public long payloadBytes() { return payloadBytes; }
    public void addPayload(int bytes) { payloadBytes += bytes; }
    public boolean closed() { return finDirections == 2; }
    public void markFin(Direction direction) {
        DirectionState state = directions.get(direction);
        if (!state.finSeen) { state.finSeen = true; finDirections++; }
    }

    public void proposeResponder(Endpoint endpoint) {
        if (responder == null) responder = endpoint;
        else if (!responder.equals(endpoint)) roleConflicted = true;
    }

    public boolean hasInitialSyn() { return initiatingDirection != null; }
    public Direction initiatingDirection() { return initiatingDirection; }
    public long initialSynSequence() { return initialSynSequence; }
    public double initialSynTime() { return initialSynTime; }
    public boolean retransmittedSyn() { return retransmittedSyn; }
    public boolean ambiguousHandshake() { return ambiguousHandshake; }
    public boolean rttRecorded() { return rttRecorded; }
    public void recordRtt() { rttRecorded = true; }
    public void markRetransmittedSyn() { retransmittedSyn = true; }
    public void markAmbiguousHandshake() { ambiguousHandshake = true; }
    public void startHandshake(Direction direction, long sequence, double time) {
        initiatingDirection = direction;
        initialSynSequence = sequence;
        initialSynTime = time;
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
