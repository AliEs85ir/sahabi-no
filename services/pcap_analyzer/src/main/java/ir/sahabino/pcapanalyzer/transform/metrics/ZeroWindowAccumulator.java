package ir.sahabino.pcapanalyzer.transform.metrics;

import ir.sahabino.pcapanalyzer.transform.dissection.TransportSegment;

public final class ZeroWindowAccumulator {
    private int count;
    public void observe(TransportSegment.Tcp packet) {
        if (packet.windowIsZero() && packet.ack() && !packet.syn() && !packet.fin() && !packet.rst()) count++;
    }
    public int count() { return count; }
}
