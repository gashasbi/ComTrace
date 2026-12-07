package io.comtrace.ghidra.process;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public final class ComTraceExecutableLocator {
    private ComTraceExecutableLocator() {
    }

    public static Path locate(String preferredPath, String home, String searchPath) {
        Path preferred = executableFile(preferredPath);
        if (preferred != null) return preferred;

        for (Path candidate : homeCandidates(home)) {
            Path executable = executableFile(candidate.toString());
            if (executable != null) return executable;
        }

        if (searchPath != null && !searchPath.isBlank()) {
            for (String directory : searchPath.split(java.util.regex.Pattern.quote(File.pathSeparator))) {
                if (directory.isBlank()) continue;
                Path executable = executableFile(safeResolve(directory.trim(), "ComTrace.exe"));
                if (executable != null) return executable;
            }
        }
        return null;
    }

    public static Path archiveFor(Path comTraceExecutable) {
        if (comTraceExecutable == null) return null;
        Path archive = comTraceExecutable.resolveSibling("ComTraceArchive.exe");
        return Files.isRegularFile(archive) ? normalize(archive) : null;
    }

    private static List<Path> homeCandidates(String home) {
        ArrayList<Path> candidates = new ArrayList<>();
        if (home == null || home.isBlank()) return candidates;
        Path root;
        try {
            root = Path.of(home.trim());
        }
        catch (RuntimeException exception) {
            return candidates;
        }

        if (root.getFileName() != null &&
                root.getFileName().toString().equalsIgnoreCase("ComTrace.exe")) {
            candidates.add(root);
            return candidates;
        }

        candidates.add(root.resolve("ComTrace.exe"));
        candidates.add(root.resolve("bin").resolve("ComTrace.exe"));
        candidates.add(root.resolve("build").resolve("Release").resolve("ComTrace.exe"));
        candidates.add(root.resolve("build").resolve("Debug").resolve("ComTrace.exe"));
        candidates.add(root.resolve("Release").resolve("ComTrace.exe"));
        candidates.add(root.resolve("Debug").resolve("ComTrace.exe"));
        return candidates;
    }

    private static String safeResolve(String directory, String fileName) {
        try {
            return Path.of(directory).resolve(fileName).toString();
        }
        catch (RuntimeException exception) {
            return "";
        }
    }

    private static Path executableFile(String value) {
        if (value == null || value.isBlank()) return null;
        try {
            Path path = Path.of(value.trim());
            if (Files.isRegularFile(path) && path.getFileName() != null &&
                    path.getFileName().toString().equalsIgnoreCase("ComTrace.exe")) {
                return normalize(path);
            }
        }
        catch (RuntimeException exception) {
            return null;
        }
        return null;
    }

    private static Path normalize(Path path) {
        try {
            return path.toRealPath();
        }
        catch (Exception exception) {
            return path.toAbsolutePath().normalize();
        }
    }
}
