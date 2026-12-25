package ir.sahabino.pcapanalyzer.load;

import ir.sahabino.pcapanalyzer.StorageException;
import ir.sahabino.pcapanalyzer.transform.CaptureMetrics;

/**
 * One row of {@code network_metrics}: a capture's identity bound to the metrics computed for it.
 *
 * <p>The identity fields are checked against the column widths of {@code deployment/init.sql} here, before the insert,
 * so an over-long scenario folder is reported as a clear failure instead of a driver error nobody can act on.
 */
public record NetworkMetricsRow(
        int applicationId,
        String scenario,
        String pcapFilename,
        String pcapHash,
        CaptureMetrics metrics) {

    static final int MAX_SCENARIO_LENGTH = 20;
    static final int MAX_FILENAME_LENGTH = 255;

    public NetworkMetricsRow {
        if (applicationId < 1) {
            throw new IllegalArgumentException("applicationId must be positive, was " + applicationId);
        }
        requireLength(scenario, MAX_SCENARIO_LENGTH, "scenario", "network_metrics.scenario");
        requireLength(pcapFilename, MAX_FILENAME_LENGTH, "pcap file name", "network_metrics.pcap_filename");
        requirePresent(pcapHash, "pcapHash");
        requirePresent(metrics, "metrics");
    }

    private static void requireLength(String value, int maximum, String what, String column) {
        requirePresent(value, what);
        if (value.length() > maximum) {
            throw new StorageException(what + " '" + value + "' is " + value.length()
                    + " characters long, but " + column + " holds at most " + maximum
                    + "; rename the folder or widen the column");
        }
    }

    private static <T> T requirePresent(T value, String what) {
        if (value == null) {
            throw new IllegalArgumentException(what + " must not be null");
        }
        return value;
    }
}
