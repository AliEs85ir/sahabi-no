package ir.sahabino.pcapanalyzer.transform.dissection;

import java.util.Objects;

public sealed interface TransportSegment permits TransportSegment.Tcp, TransportSegment.Udp {

    Protocol protocol();

    Endpoint source();

    Endpoint destination();

    int payloadLength();

    /**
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

    enum Protocol {
        TCP,
        UDP
    }
}
