package ir.sahabino.pcapanalyzer.transform.tcp;

import java.util.Map;
import java.util.TreeMap;

/** Sorted, merged half-open ranges of sequence space already observed in one direction. */
public final class SequenceRangeSet {
    private final TreeMap<Long, Long> ranges = new TreeMap<>();

    public boolean add(long start, long end) {
        if (end <= start) return false;
        boolean overlaps = false;
        Map.Entry<Long, Long> previous = ranges.floorEntry(start);
        if (previous != null && previous.getValue() >= start) {
            overlaps = previous.getValue() > start;
            start = previous.getKey();
            end = Math.max(end, previous.getValue());
            ranges.remove(previous.getKey());
        }
        Map.Entry<Long, Long> next = ranges.ceilingEntry(start);
        while (next != null && next.getKey() <= end) {
            if (next.getKey() < end) overlaps = true;
            end = Math.max(end, next.getValue());
            ranges.remove(next.getKey());
            next = ranges.ceilingEntry(start);
        }
        ranges.put(start, end);
        return overlaps;
    }
}
