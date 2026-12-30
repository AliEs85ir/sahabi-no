package ir.sahabino.pcapanalyzer.transform;

public class CaptureFormatException extends RuntimeException {
    public CaptureFormatException(String message) { super(message); }
    public CaptureFormatException(String message, Throwable cause) { super(message, cause); }
}
