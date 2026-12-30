package ir.sahabino.pcapanalyzer.transform.dissection;

import java.net.InetAddress;
import java.util.Arrays;
import java.util.Objects;

public record Endpoint(InetAddress address, int port) implements Comparable<Endpoint> {

    public Endpoint {
        Objects.requireNonNull(address, "address");
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("port must be between 0 and 65535, was " + port);
        }
    }

    @Override
    public int compareTo(Endpoint other) {
        int byAddress = Arrays.compareUnsigned(address.getAddress(), other.address.getAddress());
        return byAddress != 0 ? byAddress : Integer.compare(port, other.port);
    }

    public String describe() {
        return address.getHostAddress() + ":" + port;
    }
}
