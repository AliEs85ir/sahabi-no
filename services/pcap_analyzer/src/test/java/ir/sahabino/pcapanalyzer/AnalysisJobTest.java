package ir.sahabino.pcapanalyzer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ir.sahabino.pcapanalyzer.AnalysisJob.RunReport;
import ir.sahabino.pcapanalyzer.config.CaptureSettings;
import ir.sahabino.pcapanalyzer.extract.Application;
import ir.sahabino.pcapanalyzer.extract.CaptureExtractor;
import ir.sahabino.pcapanalyzer.load.NetworkMetricsRow;
import ir.sahabino.pcapanalyzer.support.InMemoryMetricsSink;
import ir.sahabino.pcapanalyzer.support.SyntheticTraffic;
import ir.sahabino.pcapanalyzer.support.TestPcapFiles;
import ir.sahabino.pcapanalyzer.support.TimedFrame;
import ir.sahabino.pcapanalyzer.transform.CaptureAnalyzer;

class AnalysisJobTest {

    private static final int APPLICATION_ID = 7;
    private static final Application BAHAM = new Application(APPLICATION_ID, "Baham", "ir.android.baham");

    @TempDir
    Path tempDirectory;

    private Path root;
    private InMemoryMetricsSink sink;

    @BeforeEach
    void setUp() throws IOException {
        root = Files.createDirectories(tempDirectory.resolve("pcap"));
        sink = new InMemoryMetricsSink();
    }

    @Test
    void testACaptureIsAnalyzedAndStoredForItsApplication() throws IOException {
        // Given the folder is spelled differently from the application title
        Path captureFile = writeCapture("baham", "upload", "capture-1.pcap", SyntheticTraffic.handshakeFrames());

        // When
        RunReport report = job(false).run();

        // Then
        assertEquals(new RunReport(1, 0, 0), report);
        List<NetworkMetricsRow> stored = sink.stored();
        assertEquals(1, stored.size());

        NetworkMetricsRow row = stored.get(0);
        assertEquals(APPLICATION_ID, row.applicationId());
        assertEquals("upload", row.scenario());
        assertEquals("capture-1.pcap", row.pcapFilename());
        assertEquals(TestPcapFiles.sha256Hex(captureFile), row.pcapHash());
        assertEquals(262, row.metrics().transferredBytes());
        assertEquals(100, row.metrics().payloadBytes());
        assertEquals(0.05, row.metrics().handshakeRttAverage().orElseThrow(), 1e-9);
        assertEquals(443, row.metrics().dominantServerPort().orElseThrow());
    }

    @Test
    void testACaptureFolderWithoutAnApplicationIsIgnored() throws IOException {
        // Given
        writeCapture("NoSuchApp", "upload", "capture-1.pcap", SyntheticTraffic.handshakeFrames());

        // When
        RunReport report = job(false).run();

        // Then
        assertEquals(new RunReport(0, 0, 0), report);
        assertTrue(sink.stored().isEmpty());
    }

    @Test
    void testCaptureWithAKnownContentHashIsSkipped() throws IOException {
        // Given
        Path captureFile = writeCapture("Baham", "upload", "capture-1.pcap", SyntheticTraffic.handshakeFrames());
        sink.markAnalyzed(TestPcapFiles.sha256Hex(captureFile));

        // When
        RunReport report = job(false).run();

        // Then
        assertEquals(new RunReport(0, 1, 0), report);
        assertTrue(sink.stored().isEmpty());
    }

    @Test
    void testAFailingCaptureDoesNotStopTheRest() throws IOException {
        // Given one readable capture and one truncated file
        writeCapture("Baham", "upload", "capture-1.pcap", SyntheticTraffic.handshakeFrames());
        Path brokenFile = root.resolve("Baham").resolve("upload").resolve("capture-2.pcap");
        Files.write(brokenFile, TestPcapFiles.truncatedRecordPcapBytes());

        // When
        RunReport report = job(false).run();

        // Then
        assertEquals(new RunReport(1, 0, 1), report);
        assertEquals(1, sink.stored().size());
        assertTrue(report.hasFailures());
    }

    @Test
    void testAStorageFailureIsReportedAndTheRunContinues() throws IOException {
        // Given two captures, one of which the sink rejects
        writeCapture("Baham", "upload", "a.pcap", SyntheticTraffic.handshakeFrames());
        writeCapture("Baham", "upload", "b.pcap", SyntheticTraffic.handshakeFrames());
        sink.failStoring("a.pcap");

        // When
        RunReport report = job(false).run();

        // Then
        assertEquals(new RunReport(1, 0, 1), report);
        assertEquals("b.pcap", sink.stored().get(0).pcapFilename());
    }

    @Test
    void testAProcessedCaptureIsRenamedAndNotAnalyzedAgain() throws IOException {
        // Given
        writeCapture("Baham", "upload", "capture-1.pcap", SyntheticTraffic.handshakeFrames());

        // When
        RunReport firstRun = job(true).run();

        // Then
        assertEquals(new RunReport(1, 0, 0), firstRun);
        Path processedFile = root.resolve("Baham").resolve("upload").resolve("capture-1.processed.pcap");
        assertTrue(Files.exists(processedFile));

        // When the next run starts from an empty database
        InMemoryMetricsSink secondSink = new InMemoryMetricsSink();
        RunReport secondRun = job(true, secondSink).run();

        // Then
        assertEquals(new RunReport(0, 0, 0), secondRun);
        assertTrue(secondSink.stored().isEmpty());
    }

    @Test
    void testAMissingRootIsAnEmptyRun() {
        // Given
        CaptureSettings missingRoot =
                new CaptureSettings(tempDirectory.resolve("missing"), List.of(".pcap"), false);

        // When
        RunReport report = new AnalysisJob(
                        new CaptureExtractor(missingRoot, List.of(BAHAM), sink::alreadyAnalyzed),
                        new CaptureAnalyzer(), sink)
                .run();

        // Then
        assertEquals(new RunReport(0, 0, 0), report);
        assertFalse(report.hasFailures());
    }

    private AnalysisJob job(boolean markProcessed) {
        return job(markProcessed, sink);
    }

    private AnalysisJob job(boolean markProcessed, InMemoryMetricsSink metricsSink) {
        CaptureSettings settings = new CaptureSettings(root, List.of(".pcap"), markProcessed);
        return new AnalysisJob(
                new CaptureExtractor(settings, List.of(BAHAM), metricsSink::alreadyAnalyzed),
                new CaptureAnalyzer(), metricsSink);
    }

    private Path writeCapture(String application, String scenario, String fileName, List<TimedFrame> frames)
            throws IOException {
        Path captureFile = root.resolve(application).resolve(scenario).resolve(fileName);
        Files.createDirectories(captureFile.getParent());
        TestPcapFiles.writePcap(captureFile, frames);
        return captureFile;
    }
}
