package ir.sahabino.pcapanalyzer.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ConfigLoaderTest {

    @TempDir
    Path tempDirectory;

    @Test
    void testBundledDocumentProvidesTheDefaults() {
        // When
        AnalyzerConfig config = ConfigLoader.load(Map.of("POSTGRES_PASSWORD", "test-password"));

        // Then
        assertEquals(Path.of("data/pcap"), config.capture().root());
        assertEquals(List.of(".pcap"), config.capture().extensions());
        assertFalse(config.capture().markProcessed());
        assertEquals("localhost", config.database().host());
        assertEquals(5432, config.database().port());
        assertEquals("sahabino_db", config.database().database());
        assertEquals(AnalysisSettings.defaults(), config.analysis());
    }

    @Test
    void testMissingDatabasePasswordIsRejected() {
        ConfigurationException exception = assertThrows(ConfigurationException.class,
                () -> ConfigLoader.load(Map.of()));
        assertTrue(exception.getMessage().contains("database.password"));
    }

    @Test
    void testEnvironmentOverridesTheDocument() {
        // When
        AnalyzerConfig config = ConfigLoader.load(Map.of(
                "PCAP_ROOT", "/data/captures",
                "CAPTURE_MARK_PROCESSED", "true",
                "POSTGRES_HOST", "postgres",
                "POSTGRES_PORT", "6543",
                "POSTGRES_DB", "metrics",
                "POSTGRES_USER", "collector",
                "POSTGRES_PASSWORD", "secret"));

        // Then
        assertEquals(Path.of("/data/captures"), config.capture().root());
        assertTrue(config.capture().markProcessed());
        assertEquals("postgres", config.database().host());
        assertEquals(6543, config.database().port());
        assertEquals("metrics", config.database().database());
        assertEquals("collector", config.database().user());
        assertEquals("secret", config.database().password());
    }

    @Test
    void testAnExternalDocumentReplacesTheBundledOne() throws IOException {
        // Given
        Path document = writeDocument("""
                capture:
                  root: /srv/pcap
                  extensions:
                    - .cap
                  mark-processed: true
                database:
                  host: db.internal
                  port: 15432
                  database: metrics
                  user: collector
                  password: secret
                """);

        // When
        AnalyzerConfig config = ConfigLoader.load(Map.of(ConfigLoader.CONFIG_FILE_VARIABLE, document.toString()));

        // Then
        assertEquals(Path.of("/srv/pcap"), config.capture().root());
        assertEquals(List.of(".cap"), config.capture().extensions());
        assertTrue(config.capture().markProcessed());
        assertEquals("db.internal", config.database().host());
        assertEquals(15432, config.database().port());
    }

    @Test
    void testTheEnvironmentStillWinsOverAnExternalDocument() throws IOException {
        // Given
        Path document = writeDocument("""
                capture:
                  root: /srv/pcap
                database:
                  host: db.internal
                """);

        // When
        AnalyzerConfig config = ConfigLoader.load(
                Map.of(ConfigLoader.CONFIG_FILE_VARIABLE, document.toString(), "PCAP_ROOT", "/override",
                        "POSTGRES_PASSWORD", "test-password"));

        // Then
        assertEquals(Path.of("/override"), config.capture().root());
        assertEquals("db.internal", config.database().host());
    }

    @Test
    void testAnUnknownSettingIsRejectedWithItsPath() throws IOException {
        // Given
        Path document = writeDocument("""
                capture:
                  root: /srv/pcap
                  retention-days: 3
                """);

        // When
        ConfigurationException exception = assertThrows(
                ConfigurationException.class,
                () -> ConfigLoader.load(Map.of(ConfigLoader.CONFIG_FILE_VARIABLE, document.toString())));

        // Then
        assertTrue(exception.getMessage().contains("capture.retention-days"), exception.getMessage());
    }

    @Test
    void testANonNumericPortIsRejected() throws IOException {
        // Given
        Path document = writeDocument("""
                database:
                  port: five-four-three-two
                """);

        // When
        ConfigurationException exception = assertThrows(
                ConfigurationException.class,
                () -> ConfigLoader.load(Map.of(ConfigLoader.CONFIG_FILE_VARIABLE, document.toString())));

        // Then
        assertTrue(exception.getMessage().contains("database.port"), exception.getMessage());
    }

    @Test
    void testAPortOutOfRangeIsRejected() throws IOException {
        // Given
        Path document = writeDocument("""
                database:
                  port: 70000
                """);

        // When
        ConfigurationException exception = assertThrows(
                ConfigurationException.class,
                () -> ConfigLoader.load(Map.of(ConfigLoader.CONFIG_FILE_VARIABLE, document.toString(),
                        "POSTGRES_PASSWORD", "test-password")));

        // Then
        assertTrue(exception.getMessage().contains("between 1 and 65535"), exception.getMessage());
    }

    @Test
    void testAMissingExternalDocumentIsReported() {
        // Given
        String missingDocument = tempDirectory.resolve("missing.yaml").toString();

        // When
        ConfigurationException exception = assertThrows(
                ConfigurationException.class,
                () -> ConfigLoader.load(Map.of(ConfigLoader.CONFIG_FILE_VARIABLE, missingDocument)));

        // Then
        assertTrue(exception.getMessage().contains("missing.yaml"), exception.getMessage());
    }

    @Test
    void testExtensionsGivenAsAScalarAreRejected() throws IOException {
        // Given
        Path document = writeDocument("""
                capture:
                  extensions: .pcap
                """);

        // When
        ConfigurationException exception = assertThrows(
                ConfigurationException.class,
                () -> ConfigLoader.load(Map.of(ConfigLoader.CONFIG_FILE_VARIABLE, document.toString())));

        // Then
        assertTrue(exception.getMessage().contains("capture.extensions"), exception.getMessage());
    }

    private Path writeDocument(String content) throws IOException {
        return Files.writeString(tempDirectory.resolve("analyzer-" + System.nanoTime() + ".yaml"), content);
    }

    @Test
    void testAnalysisPoliciesCanBeOverriddenAndInvalidValuesAreRejected() throws IOException {
        Path document = writeDocument("""
                analysis:
                  handshake-rtt-policy: EXCLUDE_RETRANSMITTED
                  invalid-packet-policy: SKIP_PACKET
                """);
        AnalyzerConfig config = ConfigLoader.load(Map.of(ConfigLoader.CONFIG_FILE_VARIABLE, document.toString(),
                "POSTGRES_PASSWORD", "test-password"));
        assertEquals(AnalysisSettings.HandshakeRttPolicy.EXCLUDE_RETRANSMITTED,
                config.analysis().handshakeRttPolicy());
        assertEquals(AnalysisSettings.InvalidPacketPolicy.FAIL_CAPTURE, ConfigLoader.load(Map.of(
                ConfigLoader.CONFIG_FILE_VARIABLE, document.toString(), "INVALID_PACKET_POLICY", "FAIL_CAPTURE",
                "POSTGRES_PASSWORD", "test-password"))
                .analysis().invalidPacketPolicy());
        ConfigurationException invalid = assertThrows(ConfigurationException.class, () -> ConfigLoader.load(Map.of(
                ConfigLoader.CONFIG_FILE_VARIABLE, document.toString(), "HANDSHAKE_RTT_POLICY", "UNKNOWN",
                "POSTGRES_PASSWORD", "test-password")));
        assertTrue(invalid.getMessage().contains("analysis.handshake-rtt-policy"));
    }
}
