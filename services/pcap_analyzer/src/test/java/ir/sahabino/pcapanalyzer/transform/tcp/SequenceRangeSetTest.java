package ir.sahabino.pcapanalyzer.transform.tcp;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class SequenceRangeSetTest {
    @Test
    void overlapCanSpanSeveralDisjointRangesWhileAdjacencyDoesNotCount() {
        SequenceRangeSet ranges = new SequenceRangeSet();
        assertFalse(ranges.add(0, 5));
        assertFalse(ranges.add(10, 15));
        assertFalse(ranges.add(20, 25));
        assertTrue(ranges.add(3, 22));
        assertFalse(ranges.add(25, 30));
        assertTrue(ranges.add(0, 30));
    }

    @Test
    void sequenceNumbersUnwrapAcrossUnsignedBoundary() {
        SequenceUnwrapper unwrapper = new SequenceUnwrapper();
        assertEquals(0xffff_fffeL, unwrapper.unwrap(0xffff_fffeL));
        assertEquals(0x1_0000_0000L, unwrapper.unwrap(0));
        assertEquals(0xffff_ffffL, unwrapper.unwrap(0xffff_ffffL));
    }
}
