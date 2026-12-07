package io.comtrace.ghidra.process;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ComTraceExecutableLocatorTest {
    @TempDir
    Path temporaryDirectory;

    @Test
    void prefersPreviouslyConfiguredExecutable() throws IOException {
        Path preferred = createExecutable(temporaryDirectory.resolve("preferred/ComTrace.exe"));
        createExecutable(temporaryDirectory.resolve("home/ComTrace.exe"));

        Path located = ComTraceExecutableLocator.locate(
            preferred.toString(),
            temporaryDirectory.resolve("home").toString(),
            "");

        assertEquals(preferred.toRealPath(), located);
    }

    @Test
    void discoversExecutableFromComTraceHomeBuildOutput() throws IOException {
        Path expected = createExecutable(
            temporaryDirectory.resolve("checkout/build/Release/ComTrace.exe"));

        Path located = ComTraceExecutableLocator.locate(
            "",
            temporaryDirectory.resolve("checkout").toString(),
            "");

        assertEquals(expected.toRealPath(), located);
    }

    @Test
    void discoversExecutableFromPath() throws IOException {
        Path expected = createExecutable(temporaryDirectory.resolve("path-bin/ComTrace.exe"));

        Path located = ComTraceExecutableLocator.locate(
            "",
            "",
            temporaryDirectory.resolve("path-bin").toString());

        assertEquals(expected.toRealPath(), located);
    }

    @Test
    void returnsNullWhenEngineCannotBeFound() {
        Path located = ComTraceExecutableLocator.locate(
            "",
            temporaryDirectory.resolve("missing-home").toString(),
            temporaryDirectory.resolve("missing-path").toString());

        assertNull(located);
    }

    @Test
    void findsArchiveBesideTheEngine() throws IOException {
        Path engine = createExecutable(temporaryDirectory.resolve("install/ComTrace.exe"));
        Path archive = createExecutable(temporaryDirectory.resolve("install/ComTraceArchive.exe"));

        assertEquals(archive.toRealPath(), ComTraceExecutableLocator.archiveFor(engine));
    }

    private static Path createExecutable(Path path) throws IOException {
        Files.createDirectories(path.getParent());
        return Files.createFile(path);
    }
}
