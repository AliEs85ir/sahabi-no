package ir.sahabino.pcapanalyzer;

/**
 * Signals that the database could not serve or accept a row; the affected capture is reported as failed.
 */
public class StorageException extends RuntimeException {

    public StorageException(String message) {
        super(message);
    }

    public StorageException(String message, Throwable cause) {
        super(message, cause);
    }
}
