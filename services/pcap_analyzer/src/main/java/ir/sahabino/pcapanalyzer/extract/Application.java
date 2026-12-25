package ir.sahabino.pcapanalyzer.extract;

import java.util.Objects;

/**
 * One active row of the {@code applications} table, loaded before the run starts.
 */
public record Application(int id, String title, String packageName) {

    public Application {
        if (id < 1) {
            throw new IllegalArgumentException("id must be positive, was " + id);
        }
        Objects.requireNonNull(title, "title");
        Objects.requireNonNull(packageName, "packageName");
    }
}
