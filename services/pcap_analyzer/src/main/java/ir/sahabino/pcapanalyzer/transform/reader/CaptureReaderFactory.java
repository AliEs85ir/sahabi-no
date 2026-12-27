package ir.sahabino.pcapanalyzer.transform.reader;

import java.io.IOException;
import java.nio.file.Path;

@FunctionalInterface
public interface CaptureReaderFactory {
    CaptureReader open(Path path) throws IOException;
}
