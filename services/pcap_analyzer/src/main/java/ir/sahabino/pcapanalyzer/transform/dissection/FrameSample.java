package ir.sahabino.pcapanalyzer.transform.dissection;

import java.time.Instant;
import java.util.Objects;

public sealed interface FrameSample permits FrameSample.Transport, FrameSample.Unrelated {

    int frameBytes();

    record Transport(int frameBytes, Instant timestamp, TransportSegment segment) implements FrameSample {

        public Transport {
            Objects.requireNonNull(segment, "segment");
            Objects.requireNonNull(timestamp, "timestamp");
            if (frameBytes < 0) {
                throw new IllegalArgumentException("frameBytes must not be negative");
            }
        }
    }

    record Unrelated(int frameBytes) implements FrameSample {

        public Unrelated {
            if (frameBytes < 0) {
                throw new IllegalArgumentException("frameBytes must not be negative");
            }
        }
    }
}
