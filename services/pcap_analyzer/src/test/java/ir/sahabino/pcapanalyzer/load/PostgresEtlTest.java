package ir.sahabino.pcapanalyzer.load;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.OptionalDouble;
import java.util.OptionalInt;

import org.hibernate.SessionFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import ir.sahabino.pcapanalyzer.database.HibernateDatabase;
import ir.sahabino.pcapanalyzer.extract.Application;
import ir.sahabino.pcapanalyzer.extract.PostgresInputs;
import ir.sahabino.pcapanalyzer.support.PostgresContainerExtension;
import ir.sahabino.pcapanalyzer.transform.CaptureMetrics;

@ExtendWith(PostgresContainerExtension.class)
class PostgresEtlTest {

    private SessionFactory database;
    private PostgresInputs inputs;
    private PostgresMetricsLoader loader;

    @BeforeEach
    void setUp() throws SQLException {
        PostgresContainerExtension.resetDatabase();
        database = HibernateDatabase.open(PostgresContainerExtension.config().dataSource());
        inputs = new PostgresInputs(database);
        loader = new PostgresMetricsLoader(database);
    }

    @AfterEach
    void closeDatabase() {
        if (database != null) {
            database.close();
        }
    }

    @Test
    void testOnlyNetworkAnalysisEnabledApplicationsAreLoaded() throws SQLException {
        // Given
        int activeId = PostgresContainerExtension.seedApplication("Baham", "ir.android.baham", true);
        int inactiveId = PostgresContainerExtension.seedApplication("Pinno", "app.pinno", false);
        try (Connection connection = PostgresContainerExtension.openConnection();
                Statement statement = connection.createStatement()) {
            statement.executeUpdate("UPDATE applications SET crawl_enabled = TRUE WHERE id = " + inactiveId);
        }

        // When
        List<Application> applications = inputs.networkAnalysisEnabledApplications();

        // Then
        assertEquals(1, applications.size());
        assertEquals(activeId, applications.get(0).id());
        assertEquals("Baham", applications.get(0).title());
        assertEquals("ir.android.baham", applications.get(0).packageName());
        assertTrue(applications.stream().noneMatch(application -> application.id() == inactiveId));
    }

    @Test
    void testAnUnknownHashHasNotBeenAnalyzed() {
        assertFalse(inputs.alreadyAnalyzed("a".repeat(64)));
    }

    @Test
    void testStoredMetricsCanBeReadBack() throws SQLException {
        // Given
        int applicationId = PostgresContainerExtension.seedApplication("Baham", "ir.android.baham", true);
        NetworkMetricsRow row = new NetworkMetricsRow(
                applicationId,
                "upload",
                "capture-1.pcap",
                "b".repeat(64),
                new CaptureMetrics(OptionalDouble.of(0.05), 1, 2, 3, 262, 100,
                        OptionalDouble.of(162.0 / 262), OptionalInt.of(443)));

        // When
        assertTrue(loader.store(row));

        // Then
        assertTrue(inputs.alreadyAnalyzed("b".repeat(64)));
        try (Connection connection = PostgresContainerExtension.openConnection();
                Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery("""
                        SELECT app_id, scenario, pcap_filename, handshake_rtt_avg, retransmission_count,
                               zero_window_event_count, tcp_reset_drops, total_transferred_bytes,
                               total_payload_bytes, overhead_ratio, dominant_server_port
                        FROM network_metrics
                        """)) {
            assertTrue(resultSet.next());
            assertEquals(applicationId, resultSet.getInt("app_id"));
            assertEquals("upload", resultSet.getString("scenario"));
            assertEquals("capture-1.pcap", resultSet.getString("pcap_filename"));
            assertEquals(0.05, resultSet.getDouble("handshake_rtt_avg"), 1e-9);
            assertEquals(1, resultSet.getInt("retransmission_count"));
            assertEquals(2, resultSet.getInt("zero_window_event_count"));
            assertEquals(3, resultSet.getInt("tcp_reset_drops"));
            assertEquals(262, resultSet.getLong("total_transferred_bytes"));
            assertEquals(100, resultSet.getLong("total_payload_bytes"));
            assertEquals(162.0 / 262.0, resultSet.getDouble("overhead_ratio"), 1e-9);
            assertEquals(443, resultSet.getInt("dominant_server_port"));
        }
    }

    @Test
    void testMissingMeasurementsAreStoredAsNull() throws SQLException {
        // Given
        int applicationId = PostgresContainerExtension.seedApplication("Baham", "ir.android.baham", true);
        NetworkMetricsRow row = new NetworkMetricsRow(
                applicationId,
                "upload",
                "capture-1.pcap",
                "c".repeat(64),
                new CaptureMetrics(OptionalDouble.empty(), 0, 0, 0, 0, 0,
                        OptionalDouble.empty(), OptionalInt.empty()));

        // When
        assertTrue(loader.store(row));

        // Then
        try (Connection connection = PostgresContainerExtension.openConnection();
                Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(
                        "SELECT handshake_rtt_avg, overhead_ratio, dominant_server_port FROM network_metrics")) {
            assertTrue(resultSet.next());
            assertEquals(0.0, resultSet.getDouble("handshake_rtt_avg"), 1e-9);
            assertTrue(resultSet.wasNull());
            assertEquals(0.0, resultSet.getDouble("overhead_ratio"), 1e-9);
            assertTrue(resultSet.wasNull());
            assertNull(resultSet.getObject("dominant_server_port"));
        }
    }

    @Test
    void testTheSameContentCannotBeStoredTwice() throws SQLException {
        // Given
        int applicationId = PostgresContainerExtension.seedApplication("Baham", "ir.android.baham", true);
        NetworkMetricsRow row = new NetworkMetricsRow(
                applicationId,
                "upload",
                "capture-1.pcap",
                "d".repeat(64),
                new CaptureMetrics(OptionalDouble.empty(), 0, 0, 0, 10, 0,
                        OptionalDouble.of(1.0), OptionalInt.empty()));
        assertTrue(loader.store(row));

        // The loader also handles a duplicate discovered after the initial lookup.
        assertFalse(loader.store(row));

        NetworkMetricsRow next = new NetworkMetricsRow(
                applicationId, "upload", "capture-2.pcap", "e".repeat(64), row.metrics());
        assertTrue(loader.store(next));
        assertTrue(inputs.alreadyAnalyzed(next.pcapHash()));
    }
}
