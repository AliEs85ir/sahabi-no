package ir.sahabino.pcapanalyzer.extract;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import ir.sahabino.pcapanalyzer.config.CaptureSettings;

/** A capture file and the folders that describe it. */
public record Capture(Path path, String applicationName, String scenario) {

    private static final Logger logger = LoggerFactory.getLogger(Capture.class);

    /** Computes the file identity used by both analyzers. */
    public String hash() {
        return sha256(path);
    }

    /**
     * Renames the file with the configured processed marker so a later run ignores it.
     *
     * @return {@code true} when the file was renamed, {@code false} when the file system refused
     */
    public boolean markProcessed(CaptureSettings settings) {
        Path processed = settings.processedPath(path);
        try {
            Files.move(path, processed);
            logger.info("marked {} as processed ({})", fileName(), processed.getFileName());
            return true;
        } catch (IOException exception) {
            logger.warn("could not rename {} to {}: {}", path, processed.getFileName(), exception.getMessage());
            return false;
        }
    }

    /**
     * Returns the file name without its directory, as stored in {@code network_metrics.pcap_filename}.
     */
    public String fileName() {
        return path.getFileName().toString();
    }

    @Override
    public String toString() {
        return applicationName + "/" + scenario + "/" + fileName();
    }

    private static String sha256(Path file) {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available in this JVM", exception);
        }

        byte[] buffer = new byte[64 * 1024];
        try (InputStream input = Files.newInputStream(file)) {
            int read;
            while ((read = input.read(buffer)) >= 0) {
                digest.update(buffer, 0, read);
            }
        } catch (IOException exception) {
            throw new UncheckedIOException("cannot hash " + file + ": " + exception.getMessage(), exception);
        }
        return HexFormat.of().formatHex(digest.digest());
    }
}
