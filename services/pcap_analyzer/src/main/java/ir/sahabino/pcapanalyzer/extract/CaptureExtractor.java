package ir.sahabino.pcapanalyzer.extract;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import ir.sahabino.pcapanalyzer.config.CaptureSettings;

/** Matches files to active applications and checks whether their content is already stored. */
public final class CaptureExtractor {

    private static final Logger logger = LoggerFactory.getLogger(CaptureExtractor.class);

    private final CaptureSettings settings;
    private final List<Application> applications;
    private final Predicate<String> knownHash;

    public CaptureExtractor(CaptureSettings settings, List<Application> applications, Predicate<String> knownHash) {
        this.settings = settings;
        this.applications = List.copyOf(applications);
        this.knownHash = knownHash;
    }

    public List<MatchedCapture> findCaptures() {
        Map<String, Application> byTitle = new HashMap<>();
        for (Application application : applications) {
            Application existing = byTitle.putIfAbsent(application.title().toLowerCase(Locale.ROOT), application);
            if (existing != null) {
                logger.warn("applications {} and {} share the title '{}'; using application {}",
                        existing.id(), application.id(), application.title(), existing.id());
            }
        }

        List<MatchedCapture> matches = new ArrayList<>();
        Set<String> unmatchedFolders = new HashSet<>();
        for (Capture capture : new CaptureScanner(settings).scan()) {
            Application application = byTitle.get(capture.applicationName().toLowerCase(Locale.ROOT));
            if (application != null) {
                matches.add(new MatchedCapture(capture, application.id()));
            } else if (unmatchedFolders.add(capture.applicationName())) {
                logger.error("capture folder '{}' matches no active application title; its captures are ignored",
                        capture.applicationName());
            }
        }
        return matches;
    }

    public boolean alreadyAnalyzed(String hash) {
        return knownHash.test(hash);
    }

    public void markProcessed(Capture capture) {
        if (settings.markProcessed()) {
            capture.markProcessed(settings);
        }
    }

    public record MatchedCapture(Capture capture, int applicationId) {
    }
}
