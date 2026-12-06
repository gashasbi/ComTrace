package io.comtrace.ghidra.process;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public final class ComTraceCommand {
    private ComTraceCommand() {
    }

    public static List<String> inspectEtl(
            Path comTraceExe,
            Path etlFile,
            Path peImage,
            long processId,
            long processGeneration) {
        ArrayList<String> command = new ArrayList<>();
        command.add(executable(comTraceExe));
        command.add("--inspect");
        command.add(input(etlFile));
        command.add("--analysis-json");
        if (peImage != null) {
            if (processId <= 0 || processId > 0xffff_ffffL || processGeneration <= 0) {
                throw new IllegalArgumentException("PE enrichment requires a valid PID and non-zero process generation.");
            }
            command.add("--pe-image");
            command.add(input(peImage));
            command.add("--pid");
            command.add(Long.toString(processId));
            command.add("--generation");
            command.add(Long.toUnsignedString(processGeneration));
        }
        else if (processId != 0 || processGeneration != 0) {
            throw new IllegalArgumentException("PID and generation are only valid when a PE image is supplied.");
        }
        return List.copyOf(command);
    }

    public static List<String> inspectCtra(Path archiveExe, Path ctraFile) {
        return List.of(executable(archiveExe), "--inspect", input(ctraFile), "--analysis-json");
    }

    public static List<String> inspectPe(Path comTraceExe, Path peFile) {
        return List.of(executable(comTraceExe), "--inspect-pe", input(peFile), "--json");
    }

    private static String executable(Path path) {
        if (path == null) {
            throw new IllegalArgumentException("ComTrace executable path is required.");
        }
        return path.toAbsolutePath().normalize().toString();
    }

    private static String input(Path path) {
        if (path == null) {
            throw new IllegalArgumentException("Input file path is required.");
        }
        return path.toAbsolutePath().normalize().toString();
    }
}
