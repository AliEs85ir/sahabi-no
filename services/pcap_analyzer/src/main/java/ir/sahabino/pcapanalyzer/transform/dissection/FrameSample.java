package ir.sahabino.pcapanalyzer.transform.dissection;

import java.util.Objects;
import java.time.Instant;

/**
 * What one captured frame contributes to the metrics.
 *
 * <p>The three cases are mutually exclusive and exhaustive, so the aggregation step matches over them without
 * null checks or integer flags:
 *
 * <ul>
 *   <li>{@link Transport} — TCP or UDP traffic, with the segment it carried;</li>
 *   <li>{@link Unrelated} — valid traffic that is not TCP/UDP (ICMP, ARP, ...), counted by wire bytes only;</li>
 *   <li>{@link Malformed} — a frame that could not be dissected; the analysis policy handles it.</li>
 * </ul>
 */
public sealed interface FrameSample permits FrameSample.Transport, FrameSample.Unrelated, FrameSample.Malformed {

    /**
     * Returns the size of the frame on the wire.
     */
    int frameBytes();

    /**
     * A frame that carried a TCP segment or a UDP datagram.
     */
    record Transport(int frameBytes, Instant timestamp, TransportSegment segment) implements FrameSample {

        public Transport {
            Objects.requireNonNull(segment, "segment");
            Objects.requireNonNull(timestamp, "timestamp");
            if (frameBytes < 0) {
                throw new IllegalArgumentException("frameBytes must not be negative");
            }
        }
    }

    /**
     * A dissected frame that belongs to no transport flow.
     */
    record Unrelated(int frameBytes) implements FrameSample {

        public Unrelated {
            if (frameBytes < 0) {
                throw new IllegalArgumentException("frameBytes must not be negative");
            }
        }
    }

    /**
     * A frame the dissector rejected; it carries no measurable bytes.
     */
    enum Malformed implements FrameSample {
        INSTANCE;

        @Override
        public int frameBytes() {
            return 0;
        }
    }
}
