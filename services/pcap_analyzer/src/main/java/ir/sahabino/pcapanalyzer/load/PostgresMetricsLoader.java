package ir.sahabino.pcapanalyzer.load;

import jakarta.persistence.PersistenceException;

import org.hibernate.SessionFactory;
import org.hibernate.exception.ConstraintViolationException;

import ir.sahabino.pcapanalyzer.StorageException;
import ir.sahabino.pcapanalyzer.database.NetworkMetricsEntity;
import ir.sahabino.pcapanalyzer.transform.CaptureMetrics;

/** Writes one capture's metrics in a Hibernate transaction. */
public final class PostgresMetricsLoader implements MetricsSink {

    private static final String UNIQUE_VIOLATION = "23505";
    private static final String UNIQUE_PCAP_HASH = "network_metrics_pcap_hash_key";

    private final SessionFactory database;

    public PostgresMetricsLoader(SessionFactory database) {
        this.database = database;
    }

    @Override
    public boolean store(NetworkMetricsRow row) {
        CaptureMetrics metrics = row.metrics();
        NetworkMetricsEntity entity = new NetworkMetricsEntity(
                row.applicationId(), row.scenario(), row.pcapFilename(), row.pcapHash(),
                metrics.handshakeRttAverage().isPresent() ? metrics.handshakeRttAverage().getAsDouble() : null,
                metrics.retransmissions(), metrics.zeroWindowEvents(), metrics.tcpResets(),
                metrics.transferredBytes(), metrics.payloadBytes(),
                metrics.overheadRatio().isPresent() ? metrics.overheadRatio().getAsDouble() : null,
                metrics.dominantServerPort().isPresent() ? metrics.dominantServerPort().getAsInt() : null);
        try {
            database.inTransaction(session -> session.persist(entity));
            return true;
        } catch (PersistenceException exception) {
            // A competing writer can insert the same hash after extraction checks it.
            if (exception instanceof ConstraintViolationException violation
                    && UNIQUE_VIOLATION.equals(violation.getSQLState())
                    && UNIQUE_PCAP_HASH.equals(violation.getConstraintName())) {
                return false;
            }
            throw new StorageException("cannot store the metrics of " + row.pcapFilename(), exception);
        }
    }
}
