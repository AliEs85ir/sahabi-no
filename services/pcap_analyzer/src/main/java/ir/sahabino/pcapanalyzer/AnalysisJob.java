package ir.sahabino.pcapanalyzer;

import java.io.UncheckedIOException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import ir.sahabino.pcapanalyzer.extract.Capture;
import ir.sahabino.pcapanalyzer.extract.CaptureExtractor.MatchedCapture;
import ir.sahabino.pcapanalyzer.extract.CaptureExtractor;
import ir.sahabino.pcapanalyzer.load.MetricsSink;
import ir.sahabino.pcapanalyzer.load.NetworkMetricsRow;
import ir.sahabino.pcapanalyzer.transform.CaptureAnalyzer;
import ir.sahabino.pcapanalyzer.transform.CaptureMetrics;
import ir.sahabino.pcapanalyzer.transform.CaptureFormatException;

/** Runs extract, transform and load for each capture, then reports the batch outcome. */
public final class AnalysisJob {

    private static final Logger logger = LoggerFactory.getLogger(AnalysisJob.class);

    private final CaptureExtractor extractor;
    private final CaptureAnalyzer analyzer;
    private final MetricsSink loader;

    public AnalysisJob(CaptureExtractor extractor, CaptureAnalyzer analyzer, MetricsSink loader) {
        this.extractor = extractor;
        this.analyzer = analyzer;
        this.loader = loader;
    }

    public RunReport run() {
        int analyzed = 0;
        int skipped = 0;
        int failed = 0;
        for (MatchedCapture match : extractor.findCaptures()) {
            Capture capture = match.capture();
            try {
                String hash = capture.hash();
                if (extractor.alreadyAnalyzed(hash)) {
                    skipped++;
                    logger.info("skipping {}: its content was already analyzed", capture);
                    continue;
                }

                logger.info("analyzing {}", capture);
                CaptureMetrics metrics = analyzer.analyze(capture.path());
                NetworkMetricsRow row =
                        new NetworkMetricsRow(match.applicationId(), capture.scenario(), capture.fileName(), hash, metrics);
                if (loader.store(row)) {
                    analyzed++;
                    logger.info("stored metrics for {}: {}", capture, metrics);
                    extractor.markProcessed(capture);
                } else {
                    skipped++;
                    logger.info("skipping {}: its content was stored by another run", capture);
                }
            } catch (CaptureFormatException | UncheckedIOException | StorageException exception) {
                failed++;
                logger.error("failed to analyze {}: {}", capture, exception.getMessage(), exception);
            }
        }
        logger.info("run finished: {} analyzed, {} skipped as already analyzed, {} failed", analyzed, skipped, failed);
        return new RunReport(analyzed, skipped, failed);
    }

    public record RunReport(int analyzed, int skipped, int failed) {
        public boolean hasFailures() {
            return failed > 0;
        }
    }
}
