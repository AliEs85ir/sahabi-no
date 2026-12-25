package ir.sahabino.pcapanalyzer.load;

@FunctionalInterface
public interface MetricsSink {
    /** Returns true if a row was inserted, or false if its hash was already present. */
    boolean store(NetworkMetricsRow row);
}
