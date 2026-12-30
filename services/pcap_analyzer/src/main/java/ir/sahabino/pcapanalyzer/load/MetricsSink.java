package ir.sahabino.pcapanalyzer.load;

@FunctionalInterface
public interface MetricsSink {
    boolean store(NetworkMetricsRow row);
}
