package ir.sahabino.pcapanalyzer.support;

/**
 * One frame and the capture timestamp it should be written with.
 */
public record TimedFrame(double timestampSeconds, byte[] bytes) {
}
