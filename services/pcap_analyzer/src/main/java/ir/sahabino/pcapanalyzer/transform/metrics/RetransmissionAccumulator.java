package ir.sahabino.pcapanalyzer.transform.metrics;

import ir.sahabino.pcapanalyzer.transform.dissection.TransportSegment;
import ir.sahabino.pcapanalyzer.transform.tcp.FlowKey.Direction;
import ir.sahabino.pcapanalyzer.transform.tcp.TcpConnectionState;

public final class RetransmissionAccumulator {
    private int count;

    public void observe(TransportSegment.Tcp packet, TcpConnectionState connection, Direction direction) {
        int length = packet.payloadLength() + (packet.syn() ? 1 : 0) + (packet.fin() ? 1 : 0);
        if (length > 0 && connection.direction(direction).observeSequence(packet.sequenceNumber(), length)) count++;
    }

    public int count() { return count; }
}
