package ir.sahabino.pcapanalyzer.transform.metrics;

import ir.sahabino.pcapanalyzer.transform.dissection.TransportSegment;

public final class TcpResetAccumulator {
    private int count;
    public void observe(TransportSegment.Tcp packet) { if (packet.rst()) count++; }
    public int count() { return count; }
}
