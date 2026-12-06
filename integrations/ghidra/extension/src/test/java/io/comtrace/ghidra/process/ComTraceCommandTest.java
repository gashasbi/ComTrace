package io.comtrace.ghidra.process;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;

class ComTraceCommandTest {
    private static String absolute(String path) {
        return Path.of(path).toAbsolutePath().normalize().toString();
    }

    @Test
    void buildsEtlCommandWithoutPeEnrichment() {
        List<String> command = ComTraceCommand.inspectEtl(
            Path.of("C:/ComTrace/ComTrace.exe"), Path.of("C:/traces/sample trace.etl"), null, 0, 0);
        assertEquals(List.of(absolute("C:/ComTrace/ComTrace.exe"), "--inspect",
            absolute("C:/traces/sample trace.etl"), "--analysis-json"), command);
    }

    @Test
    void buildsEtlCommandWithProcessGenerationAndPeImage() {
        List<String> command = ComTraceCommand.inspectEtl(
            Path.of("C:/ComTrace/ComTrace.exe"), Path.of("C:/traces/sample.etl"),
            Path.of("C:/Program Files/sample.exe"), 812, 3);
        assertEquals(List.of(absolute("C:/ComTrace/ComTrace.exe"), "--inspect",
            absolute("C:/traces/sample.etl"), "--analysis-json",
            "--pe-image", absolute("C:/Program Files/sample.exe"),
            "--pid", "812", "--generation", "3"), command);
    }

    @Test
    void requiresPidAndGenerationForPeEnrichment() {
        assertThrows(IllegalArgumentException.class, () -> ComTraceCommand.inspectEtl(
            Path.of("ComTrace.exe"), Path.of("sample.etl"), Path.of("sample.exe"), 812, 0));
    }

    @Test
    void buildsCtraAndPeCommands() {
        assertEquals(List.of(absolute("C:/ComTrace/ComTraceArchive.exe"), "--inspect",
            absolute("C:/traces/capture.ctra"), "--analysis-json"),
            ComTraceCommand.inspectCtra(
                Path.of("C:/ComTrace/ComTraceArchive.exe"), Path.of("C:/traces/capture.ctra")));
        assertEquals(List.of(absolute("C:/ComTrace/ComTrace.exe"), "--inspect-pe",
            absolute("C:/samples/sample.dll"), "--json"),
            ComTraceCommand.inspectPe(
                Path.of("C:/ComTrace/ComTrace.exe"), Path.of("C:/samples/sample.dll")));
    }
}
