package ir.sahabino.pcapanalyzer.transform;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.util.Objects;

import ir.sahabino.pcapanalyzer.config.AnalysisSettings;
import ir.sahabino.pcapanalyzer.config.AnalysisSettings.InvalidPacketPolicy;
import ir.sahabino.pcapanalyzer.transform.dissection.FrameSample;
import ir.sahabino.pcapanalyzer.transform.parser.PacketParser;
import ir.sahabino.pcapanalyzer.transform.reader.CaptureReader;
import ir.sahabino.pcapanalyzer.transform.reader.CaptureReaderFactory;
import ir.sahabino.pcapanalyzer.transform.reader.PcapReader;
import ir.sahabino.pcapanalyzer.transform.reader.RawPacket;

/** Streams one file into an isolated analysis session and returns only complete results. */
public final class CaptureAnalyzer {
    private final AnalysisSettings settings;
    private final PacketParser parser;
    private final CaptureReaderFactory readers;

    public CaptureAnalyzer() {
        this(AnalysisSettings.defaults());
    }

    public CaptureAnalyzer(AnalysisSettings settings) {
        this(settings, new PacketParser());
    }

    public CaptureAnalyzer(AnalysisSettings settings, PacketParser parser) {
        this(settings, parser, PcapReader::new);
    }

    public CaptureAnalyzer(AnalysisSettings settings, PacketParser parser, CaptureReaderFactory readers) {
        this.settings = Objects.requireNonNull(settings);
        this.parser = Objects.requireNonNull(parser);
        this.readers = Objects.requireNonNull(readers);
    }

    public CaptureMetrics analyze(Path path) {
        CaptureAnalysisSession session = new CaptureAnalysisSession(settings);
        long rejected = 0;
        try (CaptureReader reader = readers.open(path)) {
            parser.checkLinkType(reader.linkType());
            RawPacket packet;
            while ((packet = reader.next()) != null) {
                var sample = parsePacket(packet, reader.linkType());
                if (sample != null) {
                    session.observe(sample);
                } else {
                    rejected++;
                }
            }
        } catch (IOException exception) {
            throw new UncheckedIOException("cannot read capture " + path.getFileName(), exception);
        }
        if (rejected > 0) {
            throw new CaptureFormatException("incomplete analysis: " + rejected + " packet(s) skipped");
        }
        return session.finish();
    }

    private FrameSample parsePacket(RawPacket packet, int linkType) {
        try {
            return parser.parse(packet, linkType);
        } catch (IllegalArgumentException exception) {
            if (settings.invalidPacketPolicy() == InvalidPacketPolicy.FAIL_CAPTURE) {
                throw new CaptureFormatException("invalid packet in capture: " + exception.getMessage(), exception);
            }
            return null;
        }
    }
}
