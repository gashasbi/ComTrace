package io.comtrace.ghidra.process;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;

import org.junit.jupiter.api.Test;

class ComTraceRunnerTest {
    @Test
    void drainsOutputAfterTheRetentionLimitIsReached() throws Exception {
        byte[] source = "0123456789abcdef".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        ByteArrayInputStream input = new ByteArrayInputStream(source);

        ComTraceRunner.CapturedOutput captured = ComTraceRunner.readBounded(input, 8);

        assertEquals("01234567", new String(captured.bytes(), java.nio.charset.StandardCharsets.UTF_8));
        assertTrue(captured.truncated());
        assertEquals(0, input.available());
    }

    @Test
    void retainsOutputWhenItFitsWithinTheLimit() throws Exception {
        byte[] source = "analysis-json".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        ComTraceRunner.CapturedOutput captured =
            ComTraceRunner.readBounded(new ByteArrayInputStream(source), source.length);

        assertEquals("analysis-json",
            new String(captured.bytes(), java.nio.charset.StandardCharsets.UTF_8));
        assertFalse(captured.truncated());
    }
}
