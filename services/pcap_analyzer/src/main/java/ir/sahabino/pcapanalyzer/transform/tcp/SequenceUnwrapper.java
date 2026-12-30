package ir.sahabino.pcapanalyzer.transform.tcp;

public final class SequenceUnwrapper {
    private long anchor;
    private boolean initialized;

    public long unwrap(long unsignedSequence) {
        if (!initialized) {
            anchor = unsignedSequence;
            initialized = true;
            return anchor;
        }
        long candidate = anchor + (int) (unsignedSequence - anchor);
        if (candidate > anchor) anchor = candidate;
        return candidate;
    }
}
