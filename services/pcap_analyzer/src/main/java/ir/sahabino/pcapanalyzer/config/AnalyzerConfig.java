package ir.sahabino.pcapanalyzer.config;

import java.util.Objects;

/**
 * Everything one analysis run needs: where the captures are and how to reach PostgreSQL.
 */
public record AnalyzerConfig(CaptureSettings capture, DatabaseConfig database) {

    public AnalyzerConfig {
        Objects.requireNonNull(capture, "capture settings must not be null");
        Objects.requireNonNull(database, "database settings must not be null");
    }

    /**
     * Returns a one-line summary of the effective settings for the startup log; the password is never included.
     */
    public String describe() {
        return "capture.root=" + capture.root().toAbsolutePath()
                + ", capture.extensions=" + String.join(",", capture.extensions())
                + ", capture.markProcessed=" + capture.markProcessed()
                + ", database[" + String.join(", ", database.describe()) + "]";
    }
}
