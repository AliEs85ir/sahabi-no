package ir.sahabino.pcapanalyzer.load;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.OptionalDouble;
import java.util.OptionalInt;

import org.junit.jupiter.api.Test;

import ir.sahabino.pcapanalyzer.StorageException;
import ir.sahabino.pcapanalyzer.transform.CaptureMetrics;

class NetworkMetricsRowTest {

    private static final String HASH = "a".repeat(64);
    private static final CaptureMetrics METRICS = new CaptureMetrics(
            OptionalDouble.of(0.05), 1, 2, 3, 262, 100, OptionalDouble.of(162.0 / 262), OptionalInt.of(443));

    @Test
    void testARowCarriesTheCaptureIdentityAndItsMetrics() {
        // When
        NetworkMetricsRow row = new NetworkMetricsRow(7, "upload", "capture-1.pcap", HASH, METRICS);

        // Then
        assertEquals(7, row.applicationId());
        assertEquals("upload", row.scenario());
        assertEquals("capture-1.pcap", row.pcapFilename());
        assertEquals(HASH, row.pcapHash());
        assertEquals(METRICS, row.metrics());
    }

    @Test
    void testAScenarioLongerThanTheColumnIsRejectedBeforeTheInsert() {
        // When
        StorageException exception = assertThrows(
                StorageException.class, () -> new NetworkMetricsRow(7, "a-scenario-that-is-far-too-long", "capture-1.pcap", HASH, METRICS));

        // Then
        assertTrue(exception.getMessage().contains("scenario"), exception.getMessage());
        assertTrue(exception.getMessage().contains("20"), exception.getMessage());
    }

    @Test
    void testAFileNameLongerThanTheColumnIsRejectedBeforeTheInsert() {
        // When
        StorageException exception = assertThrows(
                StorageException.class, () -> new NetworkMetricsRow(7, "upload", "x".repeat(256) + ".pcap", HASH, METRICS));

        // Then
        assertTrue(exception.getMessage().contains("pcap file name"), exception.getMessage());
    }
}
