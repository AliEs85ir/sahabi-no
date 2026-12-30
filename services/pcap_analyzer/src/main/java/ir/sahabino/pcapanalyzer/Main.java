package ir.sahabino.pcapanalyzer;

import java.io.UncheckedIOException;

import org.hibernate.SessionFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import ir.sahabino.pcapanalyzer.config.AnalyzerConfig;
import ir.sahabino.pcapanalyzer.config.ConfigLoader;
import ir.sahabino.pcapanalyzer.config.ConfigurationException;
import ir.sahabino.pcapanalyzer.database.HibernateDatabase;
import ir.sahabino.pcapanalyzer.extract.CaptureExtractor;
import ir.sahabino.pcapanalyzer.extract.PostgresInputs;
import ir.sahabino.pcapanalyzer.load.PostgresMetricsLoader;
import ir.sahabino.pcapanalyzer.transform.CaptureAnalyzer;

public final class Main {

    private static final Logger logger = LoggerFactory.getLogger(Main.class);

    private Main() {
    }

    public static void main(String[] args) {
        if (run() != 0) {
            System.exit(1);
        }
    }

    private static int run() {
        try {
            AnalyzerConfig config = ConfigLoader.load();
            logger.info("starting the pcap analyzer with {}", config.describe());

            try (SessionFactory database = HibernateDatabase.open(config.database().dataSource())) {
                PostgresInputs inputs = new PostgresInputs(database);
                CaptureExtractor extractor =
                        new CaptureExtractor(config.capture(), inputs.networkAnalysisEnabledApplications(),
                                inputs::alreadyAnalyzed);
                AnalysisJob job = new AnalysisJob(
                        extractor, new CaptureAnalyzer(config.analysis()), new PostgresMetricsLoader(database));
                return job.run().hasFailures() ? 1 : 0;
            }
        } catch (ConfigurationException | StorageException | UncheckedIOException exception) {
            logger.error("cannot run the pcap analyzer: {}", exception.getMessage(), exception);
            return 1;
        }
    }
}
