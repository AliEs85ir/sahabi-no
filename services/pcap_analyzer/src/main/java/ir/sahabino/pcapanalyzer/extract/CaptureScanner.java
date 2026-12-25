package ir.sahabino.pcapanalyzer.extract;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import ir.sahabino.pcapanalyzer.config.CaptureSettings;

/**
 * Finds the captures under the configured root, in the {@code <application>/<scenario>/<capture>} layout.
 */
public final class CaptureScanner {

    private static final Logger logger = LoggerFactory.getLogger(CaptureScanner.class);
    private static final int LAYOUT_DEPTH = 3;

    private final CaptureSettings settings;

    public CaptureScanner(CaptureSettings settings) {
        this.settings = Objects.requireNonNull(settings, "settings");
    }

    /**
     * Returns every capture file under the root, ordered by path so a run is reproducible.
     */
    public List<Capture> scan() {
        Path root = settings.root();
        if (!Files.isDirectory(root)) {
            logger.warn("capture root {} is not a directory; there is nothing to analyze", root.toAbsolutePath());
            return List.of();
        }

        try (Stream<Path> tree = Files.walk(root, LAYOUT_DEPTH)) {
            return tree.filter(Files::isRegularFile)
                    .filter(this::isAtLayoutDepth)
                    .filter(settings::isCaptureFile)
                    .map(file -> toCapture(root, file))
                    .sorted(Comparator.comparing(Capture::path))
                    .toList();
        } catch (IOException exception) {
            throw new UncheckedIOException("cannot scan " + root.toAbsolutePath() + ": " + exception.getMessage(),
                    exception);
        }
    }

    private boolean isAtLayoutDepth(Path file) {
        return settings.root().relativize(file).getNameCount() == LAYOUT_DEPTH;
    }

    private Capture toCapture(Path root, Path file) {
        Path relative = root.relativize(file);
        return new Capture(file, relative.getName(0).toString(), relative.getName(1).toString());
    }
}
