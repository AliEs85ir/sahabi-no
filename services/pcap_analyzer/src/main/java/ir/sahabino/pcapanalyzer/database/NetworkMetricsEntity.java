package ir.sahabino.pcapanalyzer.database;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.annotations.NaturalId;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "network_metrics")
public class NetworkMetricsEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Integer id;

    @Column(name = "app_id", nullable = false)
    private int applicationId;

    @Column(length = 20, nullable = false)
    private String scenario;

    @Column(name = "pcap_filename", nullable = false)
    private String pcapFilename;

    @NaturalId
    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "pcap_hash", length = 64, nullable = false, unique = true)
    private String pcapHash;

    @Column(name = "handshake_rtt_avg")
    private Double handshakeRttAverage;

    @Column(name = "retransmission_count", nullable = false)
    private int retransmissions;

    @Column(name = "zero_window_event_count", nullable = false)
    private int zeroWindowEvents;

    @Column(name = "tcp_reset_drops", nullable = false)
    private int tcpResets;

    @Column(name = "total_transferred_bytes", nullable = false)
    private long transferredBytes;

    @Column(name = "total_payload_bytes", nullable = false)
    private long payloadBytes;

    @Column(name = "overhead_ratio")
    private Double overheadRatio;

    @Column(name = "dominant_server_port")
    private Integer dominantServerPort;

    protected NetworkMetricsEntity() {
    }

    public NetworkMetricsEntity(
            int applicationId, String scenario, String pcapFilename, String pcapHash,
            Double handshakeRttAverage, int retransmissions, int zeroWindowEvents, int tcpResets,
            long transferredBytes, long payloadBytes, Double overheadRatio, Integer dominantServerPort) {
        this.applicationId = applicationId;
        this.scenario = scenario;
        this.pcapFilename = pcapFilename;
        this.pcapHash = pcapHash;
        this.handshakeRttAverage = handshakeRttAverage;
        this.retransmissions = retransmissions;
        this.zeroWindowEvents = zeroWindowEvents;
        this.tcpResets = tcpResets;
        this.transferredBytes = transferredBytes;
        this.payloadBytes = payloadBytes;
        this.overheadRatio = overheadRatio;
        this.dominantServerPort = dominantServerPort;
    }
}
