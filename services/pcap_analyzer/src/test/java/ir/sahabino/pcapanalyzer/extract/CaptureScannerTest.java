package ir.sahabino.pcapanalyzer.extract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ir.sahabino.pcapanalyzer.config.CaptureSettings;
import ir.sahabino.pcapanalyzer.support.SyntheticTraffic;
import ir.sahabino.pcapanalyzer.support.TestPcapFiles;
import ir.sahabino.pcapanalyzer.support.TimedFrame;

class CaptureScannerTest {

    @TempDir
    Path tempDirectory;

    @Test
    void testCapturesAreFoundInTheApplicationScenarioLayout() throws IOException {
        // Given
        Path captureFile = writeCapture("Baham", "upload", "capture-1.pcap");
        writeCapture("Baham", "upload", "capture-2.PCAP");

        // When
        List<Capture> captures = scanner(false).scan();

        // Then
        assertEquals(2, captures.size());
        assertEquals(captureFile.getFileName().toString(), captures.get(0).fileName());
        assertEquals("Baham", captures.get(0).applicationName());
        assertEquals("upload", captures.get(0).scenario());
    }

    @Test
    void testPcapngFilesAreIgnored() throws IOException {
        writeCapture("Baham", "download", "capture.pcapng");

        assertTrue(scanner(false).scan().isEmpty());
    }

    @Test
    void testUnsupportedFilesAndDeepNestingAreIgnored() throws IOException {
        // Given
        writeCapture("Baham", "upload", "capture-1.pcap");
        Files.writeString(tempDirectory.resolve("Baham").resolve("upload").resolve("notes.txt"), "not a capture");
        Files.createDirectories(tempDirectory.resolve("Baham").resolve("upload").resolve("nested"));
        TestPcapFiles.writePcap(
                tempDirectory.resolve("Baham").resolve("upload").resolve("nested").resolve("deep.pcap"),
                List.of(new TimedFrame(1.0, SyntheticTraffic.arpFrame())));

        // When
        List<Capture> captures = scanner(false).scan();

        // Then
        assertEquals(1, captures.size());
    }

    @Test
    void testMarkedCapturesAreIgnored() throws IOException {
        // Given
        writeCapture("Baham", "upload", "capture-1.processed.pcap");
        writeCapture("Baham", "upload", "capture-2.pcap");

        // When
        List<Capture> captures = scanner(false).scan();

        // Then
        assertEquals(1, captures.size());
        assertEquals("capture-2.pcap", captures.get(0).fileName());
    }

    @Test
    void testAMissingRootYieldsNoCaptures() {
        // When
        List<Capture> captures = new CaptureScanner(
                        new CaptureSettings(tempDirectory.resolve("missing"), List.of(".pcap"), false))
                .scan();

        // Then
        assertTrue(captures.isEmpty());
    }

    @Test
    void testDiscoveryIsOrderedByPath() throws IOException {
        // Given
        writeCapture("Zeta", "upload", "b.pcap");
        writeCapture("Alpha", "download", "c.pcap");
        writeCapture("Alpha", "download", "a.pcap");

        // When
        List<Capture> captures = scanner(false).scan();

        // Then
        assertEquals(
                List.of("a.pcap", "c.pcap", "b.pcap"),
                captures.stream().map(Capture::fileName).toList());
    }

    @Test
    void testHashIsTheSha256OfTheFileContent() throws IOException {
        // Given
        Path captureFile = writeCapture("Baham", "upload", "capture-1.pcap");
        Capture capture = scanner(false).scan().get(0);

        // When / Then
        assertEquals(TestPcapFiles.sha256Hex(captureFile), capture.hash());
    }

    @Test
    void testMarkingACaptureRenamesItWithTheProcessedMarker() throws IOException {
        // Given
        Path captureFile = writeCapture("Baham", "upload", "capture-1.pcap");
        CaptureSettings settings = new CaptureSettings(tempDirectory, List.of(".pcap"), true);
        Capture capture = new CaptureScanner(settings).scan().get(0);

        // When
        boolean renamed = capture.markProcessed(settings);

        // Then
        assertTrue(renamed);
        assertFalse(Files.exists(captureFile));
        assertTrue(Files.exists(tempDirectory.resolve("Baham").resolve("upload").resolve("capture-1.processed.pcap")));
        assertTrue(new CaptureScanner(settings).scan().isEmpty());
    }

    private CaptureScanner scanner(boolean markProcessed) {
        return new CaptureScanner(new CaptureSettings(tempDirectory, List.of(".pcap"), markProcessed));
    }

    private Path writeCapture(String application, String scenario, String fileName) throws IOException {
        Path captureFile = tempDirectory.resolve(application).resolve(scenario).resolve(fileName);
        Files.createDirectories(captureFile.getParent());
        TestPcapFiles.writePcap(captureFile, List.of(new TimedFrame(1.0, SyntheticTraffic.arpFrame())));
        return captureFile;
    }
}
