package ir.sahabino.pcapanalyzer.support;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ir.sahabino.pcapanalyzer.StorageException;
import ir.sahabino.pcapanalyzer.load.MetricsSink;
import ir.sahabino.pcapanalyzer.load.NetworkMetricsRow;

/**
 * In-memory sink that behaves like the PostgreSQL one, including its ability to reject one row.
 */
public final class InMemoryMetricsSink implements MetricsSink {

    private final Set<String> analyzedHashes = new HashSet<>();
    private final Set<String> failingFileNames = new HashSet<>();
    private final List<NetworkMetricsRow> stored = new ArrayList<>();

    public boolean alreadyAnalyzed(String pcapHash) {
        return analyzedHashes.contains(pcapHash);
    }

    @Override
    public boolean store(NetworkMetricsRow row) {
        if (failingFileNames.contains(row.pcapFilename())) {
            throw new StorageException("simulated persistence failure for " + row.pcapFilename());
        }
        if (!analyzedHashes.add(row.pcapHash())) {
            return false;
        }
        stored.add(row);
        return true;
    }

    /**
     * Registers a hash as already analyzed.
     */
    public void markAnalyzed(String pcapHash) {
        analyzedHashes.add(pcapHash);
    }

    /**
     * Makes the sink reject every row with this file name.
     */
    public void failStoring(String pcapFileName) {
        failingFileNames.add(pcapFileName);
    }

    public List<NetworkMetricsRow> stored() {
        return List.copyOf(stored);
    }
}
