package ir.sahabino.pcapanalyzer.transform.dissection;

import java.util.Objects;

/**
 * One decoded transport segment or datagram.
 *
 * <p>TCP keeps the connection state the metrics need; UDP only carries byte counters. The protocol is part of the
 * type, so a caller that only cares about TCP says so by matching on {@link Tcp}.
 */
public sealed interface TransportSegment permits TransportSegment.Tcp, TransportSegment.Udp {

    /**
     * Returns the transport protocol this segment belongs to.
     */
    Protocol protocol();

    Endpoint source();

    Endpoint destination();

    int payloadLength();

    /**
     * One TCP segment.
     *
     * @param sequenceNumber sequence number of the segment (including SYN when present), as an unsigned 32-bit value
     * @param windowIsZero whether the receiver advertised a zero window with this segment
     */
    record Tcp(
            Endpoint source,
            Endpoint destination,
            int payloadLength,
            long sequenceNumber,
            boolean syn,
            boolean ack,
            boolean rst,
            boolean windowIsZero,
            boolean fin,
            long acknowledgmentNumber) implements TransportSegment {

        public Tcp {
            Objects.requireNonNull(source, "source");
            Objects.requireNonNull(destination, "destination");
            if (payloadLength < 0) {
                throw new IllegalArgumentException("payloadLength must not be negative");
            }
        }

        @Override
        public Protocol protocol() {
            return Protocol.TCP;
        }
    }

    /**
     * One UDP datagram.
     */
    record Udp(Endpoint source, Endpoint destination, int payloadLength) implements TransportSegment {

        public Udp {
            Objects.requireNonNull(source, "source");
            Objects.requireNonNull(destination, "destination");
            if (payloadLength < 0) {
                throw new IllegalArgumentException("payloadLength must not be negative");
            }
        }

        @Override
        public Protocol protocol() {
            return Protocol.UDP;
        }
    }

    /**
     * Transport protocols the analyzer separates into distinct flows.
     */
    enum Protocol {
        TCP,
        UDP
    }
}
