package ir.sahabino.pcapanalyzer.transform.dissection;

import java.net.InetAddress;
import java.util.Arrays;
import java.util.Objects;

/**
 * One side of a transport flow: an address and a port.
 *
 * <p>The address stays an {@link InetAddress} — the form the packet library already hands out — so no packet is
 * rendered to text and parsed back just to be identified, and IPv4 and IPv6 addresses compare correctly.
 */
public record Endpoint(InetAddress address, int port) implements Comparable<Endpoint> {

    public Endpoint {
        Objects.requireNonNull(address, "address");
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("port must be between 0 and 65535, was " + port);
        }
    }

    /**
     * Orders endpoints by address bytes and then by port, so a flow can sort its two ends into a canonical order.
     */
    @Override
    public int compareTo(Endpoint other) {
        int byAddress = Arrays.compareUnsigned(address.getAddress(), other.address.getAddress());
        return byAddress != 0 ? byAddress : Integer.compare(port, other.port);
    }

    /**
     * Returns the endpoint as {@code address:port}, for log messages.
     */
    public String describe() {
        return address.getHostAddress() + ":" + port;
    }
}
