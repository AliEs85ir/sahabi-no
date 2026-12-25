package ir.sahabino.pcapanalyzer.config;

import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Capture-side configuration: the root that holds {@code <application>/<scenario>/<capture>}, the suffixes that
 * count as captures, and whether an analyzed file is marked by renaming it.
 *
 * @param root directory scanned for captures
 * @param extensions suffixes treated as captures, compared case-insensitively (for example {@code .pcap})
 * @param markProcessed whether a successfully stored capture is renamed to {@code <name>.processed.<suffix>}
 */
public record CaptureSettings(Path root, List<String> extensions, boolean markProcessed) {

    public static final String DEFAULT_ROOT = "data/pcap";
    public static final List<String> DEFAULT_EXTENSIONS = List.of(".pcap");

    private static final String PROCESSED_INFIX = ".processed";

    public CaptureSettings {
        Objects.requireNonNull(root, "capture.root must not be null");
        extensions = normalise(extensions);
        if (extensions.isEmpty()) {
            throw new ConfigurationException("capture.extensions must list at least one capture suffix");
        }
    }

    /**
     * Returns whether this file is a capture this run should look at, ignoring already marked files.
     */
    public boolean isCaptureFile(Path file) {
        String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
        return !isMarkedProcessed(name) && extensions.stream().anyMatch(name::endsWith);
    }

    /**
     * Returns the name a successful run renames this capture to, with the marker in front of the suffix
     * ({@code download.pcap} becomes {@code download.processed.pcap}).
     */
    public Path processedPath(Path captureFile) {
        String name = captureFile.getFileName().toString();
        int suffixStart = name.lastIndexOf('.');
        String stem = suffixStart < 0 ? name : name.substring(0, suffixStart);
        String suffix = suffixStart < 0 ? "" : name.substring(suffixStart);
        return captureFile.resolveSibling(stem + PROCESSED_INFIX + suffix);
    }

    private static boolean isMarkedProcessed(String name) {
        int suffixStart = name.lastIndexOf('.');
        String stem = suffixStart < 0 ? name : name.substring(0, suffixStart);
        return stem.endsWith(PROCESSED_INFIX);
    }

    private static List<String> normalise(List<String> extensions) {
        Objects.requireNonNull(extensions, "capture.extensions must not be null");
        return extensions.stream()
                .map(extension -> extension.trim().toLowerCase(Locale.ROOT))
                .map(extension -> extension.startsWith(".") ? extension : "." + extension)
                .filter(extension -> !extension.equals("."))
                .toList();
    }
}
