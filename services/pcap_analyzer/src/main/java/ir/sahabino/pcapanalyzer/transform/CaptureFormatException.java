package ir.sahabino.pcapanalyzer.transform;

/** A capture cannot be safely represented by complete metrics. */
public class CaptureFormatException extends RuntimeException {
    public CaptureFormatException(String message) { super(message); }
    public CaptureFormatException(String message, Throwable cause) { super(message, cause); }
}
