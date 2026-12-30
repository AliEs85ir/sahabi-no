package ir.sahabino.pcapanalyzer.config;

import java.util.Objects;

public record AnalyzerConfig(CaptureSettings capture, DatabaseConfig database, AnalysisSettings analysis) {

    public AnalyzerConfig(CaptureSettings capture, DatabaseConfig database) {
        this(capture, database, AnalysisSettings.defaults());
    }

    public AnalyzerConfig {
        Objects.requireNonNull(capture, "capture settings must not be null");
        Objects.requireNonNull(database, "database settings must not be null");
        Objects.requireNonNull(analysis, "analysis settings must not be null");
    }

    public String describe() {
        return "capture.root=" + capture.root().toAbsolutePath()
                + ", capture.extensions=" + String.join(",", capture.extensions())
                + ", capture.markProcessed=" + capture.markProcessed()
                + ", analysis=" + analysis
                + ", database[" + String.join(", ", database.describe()) + "]";
    }
}
