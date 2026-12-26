package ir.sahabino.pcapanalyzer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import org.hibernate.SessionFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;

import ir.sahabino.pcapanalyzer.database.HibernateDatabase;
import ir.sahabino.pcapanalyzer.AnalysisJob.RunReport;
import ir.sahabino.pcapanalyzer.config.CaptureSettings;
import ir.sahabino.pcapanalyzer.extract.CaptureExtractor;
import ir.sahabino.pcapanalyzer.extract.PostgresInputs;
import ir.sahabino.pcapanalyzer.load.PostgresMetricsLoader;
import ir.sahabino.pcapanalyzer.support.PostgresContainerExtension;
import ir.sahabino.pcapanalyzer.support.SyntheticTraffic;
import ir.sahabino.pcapanalyzer.support.TestPcapFiles;
import ir.sahabino.pcapanalyzer.transform.CaptureAnalyzer;

@ExtendWith(PostgresContainerExtension.class)
class AnalysisJobIntegrationTest {

    @TempDir
    Path tempDirectory;

    private SessionFactory database;
    private PostgresInputs inputs;
    private PostgresMetricsLoader loader;
    private Path root;
    private CaptureSettings settings;

    @BeforeEach
    void setUp() throws SQLException {
        PostgresContainerExtension.resetDatabase();
        database = HibernateDatabase.open(PostgresContainerExtension.config().dataSource());
        inputs = new PostgresInputs(database);
        loader = new PostgresMetricsLoader(database);
        root = tempDirectory.resolve("pcap");
        settings = new CaptureSettings(root, List.of(".pcap"), false);
    }

    @AfterEach
    void closeDatabase() {
        if (database != null) {
            database.close();
        }
    }

    @Test
    void testACaptureIsAnalyzedIntoTheDatabaseOnce() throws IOException, SQLException {
        // Given
        int applicationId = PostgresContainerExtension.seedApplication("Baham", "ir.android.baham", true);
        Path captureFile = root.resolve("Baham").resolve("upload").resolve("capture-1.pcap");
        Files.createDirectories(captureFile.getParent());
        TestPcapFiles.writePcap(captureFile, SyntheticTraffic.handshakeFrames());

        // When
        RunReport firstRun = job().run();

        // Then
        assertEquals(new RunReport(1, 0, 0), firstRun);
        try (Connection connection = PostgresContainerExtension.openConnection();
                Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery("""
                        SELECT app_id, scenario, pcap_filename, total_transferred_bytes, total_payload_bytes,
                               handshake_rtt_avg, dominant_server_port
                        FROM network_metrics
                        """)) {
            assertTrue(resultSet.next());
            assertEquals(applicationId, resultSet.getInt("app_id"));
            assertEquals("upload", resultSet.getString("scenario"));
            assertEquals("capture-1.pcap", resultSet.getString("pcap_filename"));
            assertEquals(262, resultSet.getLong("total_transferred_bytes"));
            assertEquals(100, resultSet.getLong("total_payload_bytes"));
            assertEquals(0.05, resultSet.getDouble("handshake_rtt_avg"), 1e-9);
            assertEquals(443, resultSet.getInt("dominant_server_port"));
        }

        // When the same tree is analyzed again
        RunReport secondRun = job().run();

        // Then it is recognised by its content hash and left alone
        assertEquals(new RunReport(0, 1, 0), secondRun);
    }

    private AnalysisJob job() {
        return new AnalysisJob(
                new CaptureExtractor(settings, inputs.networkAnalysisEnabledApplications(), inputs::alreadyAnalyzed),
                new CaptureAnalyzer(),
                loader);
    }
}
