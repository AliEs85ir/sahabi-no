package ir.sahabino.pcapanalyzer.config;

/**
 * Signals settings that are missing, unreadable or invalid. It is raised while the process starts, before any
 * capture is touched, so the service never runs on a configuration it cannot honour.
 */
public class ConfigurationException extends RuntimeException {

    public ConfigurationException(String message) {
        super(message);
    }

    public ConfigurationException(String message, Throwable cause) {
        super(message, cause);
    }
}
