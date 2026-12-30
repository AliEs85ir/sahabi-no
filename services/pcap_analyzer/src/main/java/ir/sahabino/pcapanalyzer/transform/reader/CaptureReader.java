package ir.sahabino.pcapanalyzer.transform.reader;

import java.io.IOException;

public interface CaptureReader extends AutoCloseable {
    int linkType();
    RawPacket next() throws IOException;
    @Override
    void close() throws IOException;
}
