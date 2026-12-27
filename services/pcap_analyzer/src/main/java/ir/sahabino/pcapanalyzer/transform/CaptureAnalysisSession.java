package ir.sahabino.pcapanalyzer.transform;

import ir.sahabino.pcapanalyzer.config.AnalysisSettings;
import ir.sahabino.pcapanalyzer.transform.dissection.FrameSample;
import ir.sahabino.pcapanalyzer.transform.dissection.TransportSegment;
import ir.sahabino.pcapanalyzer.transform.metrics.DominantServerPortAccumulator;
import ir.sahabino.pcapanalyzer.transform.metrics.HandshakeRttAccumulator;
import ir.sahabino.pcapanalyzer.transform.metrics.RetransmissionAccumulator;
import ir.sahabino.pcapanalyzer.transform.metrics.TcpResetAccumulator;
import ir.sahabino.pcapanalyzer.transform.metrics.TrafficVolumeAccumulator;
import ir.sahabino.pcapanalyzer.transform.metrics.ZeroWindowAccumulator;
import ir.sahabino.pcapanalyzer.transform.tcp.TcpConnectionTracker;

/** All mutable measurements belong to a single file. */
final class CaptureAnalysisSession {
    private final TrafficVolumeAccumulator volume = new TrafficVolumeAccumulator();
    private final HandshakeRttAccumulator handshake;
    private final RetransmissionAccumulator retransmissions = new RetransmissionAccumulator();
    private final ZeroWindowAccumulator zeroWindows = new ZeroWindowAccumulator();
    private final TcpResetAccumulator resets = new TcpResetAccumulator();
    private final DominantServerPortAccumulator ports = new DominantServerPortAccumulator();
    private final TcpConnectionTracker connections;

    CaptureAnalysisSession(AnalysisSettings settings) {
        handshake = new HandshakeRttAccumulator(settings.handshakeRttPolicy());
        connections = new TcpConnectionTracker(connection -> {
            handshake.complete(connection);
            ports.complete(connection);
        });
    }

    void observe(FrameSample sample) {
        if (sample instanceof FrameSample.Unrelated) {
            volume.add(sample.frameBytes(), 0);
        } else if (sample instanceof FrameSample.Transport transport) {
            TransportSegment segment = transport.segment();
            volume.add(sample.frameBytes(), segment.payloadLength());
            if (segment instanceof TransportSegment.Tcp tcp) {
                var observation = connections.observe(tcp, transport.timestamp());
                var connection = observation.connection();
                var direction = observation.direction();
                connection.addPayload(tcp.payloadLength());
                retransmissions.observe(tcp, connection, direction);
                zeroWindows.observe(tcp);
                resets.observe(tcp);
                if (tcp.fin()) connection.markFin(direction);
            }
        }
    }

    CaptureMetrics finish() {
        connections.finish();
        return new CaptureMetrics(handshake.averageSeconds(), retransmissions.count(), zeroWindows.count(),
                resets.count(), volume.transferredBytes(), volume.payloadBytes(), volume.overheadRatio(),
                ports.dominantPort());
    }
}
