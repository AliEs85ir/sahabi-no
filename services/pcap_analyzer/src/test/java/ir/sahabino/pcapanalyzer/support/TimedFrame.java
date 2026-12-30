package ir.sahabino.pcapanalyzer.support;

public record TimedFrame(double timestampSeconds, byte[] bytes) {
}
