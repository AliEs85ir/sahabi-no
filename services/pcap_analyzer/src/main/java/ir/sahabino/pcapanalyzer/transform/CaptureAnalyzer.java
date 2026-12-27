package ir.sahabino.pcapanalyzer.transform;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.util.Objects;

import ir.sahabino.pcapanalyzer.config.AnalysisSettings;
import ir.sahabino.pcapanalyzer.config.AnalysisSettings.InvalidPacketPolicy;
import ir.sahabino.pcapanalyzer.transform.parser.PacketParser;
import ir.sahabino.pcapanalyzer.transform.reader.PcapReader;
import ir.sahabino.pcapanalyzer.transform.reader.RawPacket;

/** Streams one file into an isolated analysis session and returns only complete results. */
public final class CaptureAnalyzer {
    private final AnalysisSettings settings;
    private final PacketParser parser;

    public CaptureAnalyzer() { this(AnalysisSettings.defaults()); }
    public CaptureAnalyzer(AnalysisSettings settings) { this(settings, new PacketParser()); }
    public CaptureAnalyzer(AnalysisSettings settings, PacketParser parser) {
        this.settings = Objects.requireNonNull(settings);
        this.parser = Objects.requireNonNull(parser);
    }

    public CaptureMetrics analyze(Path path) {
        CaptureAnalysisSession session = new CaptureAnalysisSession(settings);
        long rejected = 0;
        try (PcapReader reader = new PcapReader(path)) {
            parser.checkLinkType(reader.linkType());
            RawPacket packet;
            while ((packet = reader.next()) != null) {
                try {
                    session.observe(parser.parse(packet, reader.linkType()));
                } catch (IllegalArgumentException exception) {
                    if (settings.invalidPacketPolicy() == InvalidPacketPolicy.FAIL_CAPTURE) {
                        throw new CaptureFormatException("invalid packet in capture: " + exception.getMessage(), exception);
                    }
                    rejected++;
                }
            }
        } catch (IOException exception) {
            throw new UncheckedIOException("cannot read capture " + path.getFileName(), exception);
        }
        if (rejected > 0) throw new CaptureFormatException("incomplete analysis: " + rejected + " packet(s) skipped");
        return session.finish();
    }
}
