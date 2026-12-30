package ir.sahabino.pcapanalyzer.transform.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import ir.sahabino.pcapanalyzer.support.SyntheticTraffic;
import ir.sahabino.pcapanalyzer.transform.dissection.FrameSample;
import ir.sahabino.pcapanalyzer.transform.reader.RawPacket;

class PacketParserTest {
    private final PacketParser parser = new PacketParser();

    @Test
    void stackedVlanTypesPreserveUnknownInnerType() {
        byte[] plain = tcpFrame();
        byte[] tagged = new byte[plain.length + 8];
        System.arraycopy(plain, 0, tagged, 0, 12);
        tagged[12] = (byte) 0x88;
        tagged[13] = (byte) 0xa8;
        tagged[16] = (byte) 0x81;
        tagged[17] = 0;
        tagged[20] = 0x12;
        tagged[21] = 0x34;
        System.arraycopy(plain, 14, tagged, 22, plain.length - 14);

        FrameSample sample = parser.parse(packet(tagged), 1);
        assertEquals(tagged.length, assertInstanceOf(FrameSample.Unrelated.class, sample).frameBytes());
    }

    @Test
    void unknownEtherTypeRemainsUnrelated() {
        byte[] frame = tcpFrame();
        frame[12] = 0x12;
        frame[13] = 0x34;

        FrameSample sample = parser.parse(packet(frame), 1);
        assertEquals(frame.length, assertInstanceOf(FrameSample.Unrelated.class, sample).frameBytes());
    }

    private static byte[] tcpFrame() {
        return SyntheticTraffic.tcpFrame(SyntheticTraffic.CLIENT_IP, SyntheticTraffic.SERVER_IP,
                SyntheticTraffic.CLIENT_PORT, SyntheticTraffic.SERVER_PORT, 1, 0,
                SyntheticTraffic.TH_ACK, 65535, new byte[5]);
    }

    private static RawPacket packet(byte[] frame) {
        return new RawPacket(frame, frame.length, Instant.EPOCH);
    }
}
