package io.comtrace.ghidra.process;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

public final class ComTraceRunner {
    private static final long TIMEOUT_SECONDS = 600;
    private static final int MAX_STDOUT_BYTES = 64 * 1024 * 1024;
    private static final int MAX_STDERR_BYTES = 4 * 1024 * 1024;

    private ComTraceRunner() {
    }

    public static String run(List<String> command, Path workingDirectory)
            throws IOException, InterruptedException {
        if (command == null || command.isEmpty()) {
            throw new IllegalArgumentException("Command is empty.");
        }
        ProcessBuilder builder = new ProcessBuilder(command);
        if (workingDirectory != null) {
            builder.directory(workingDirectory.toAbsolutePath().normalize().toFile());
        }

        Process process = builder.start();
        ExecutorService readers = Executors.newFixedThreadPool(2);
        Future<byte[]> stdoutFuture = readers.submit(() -> readBounded(process.getInputStream(), MAX_STDOUT_BYTES));
        Future<byte[]> stderrFuture = readers.submit(() -> readBounded(process.getErrorStream(), MAX_STDERR_BYTES));

        try {
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new IOException("ComTrace did not finish within ten minutes.");
            }

            byte[] stdout = get(stdoutFuture);
            byte[] stderr = get(stderrFuture);
            String output = new String(stdout, StandardCharsets.UTF_8);
            if (!output.isEmpty() && output.charAt(0) == '\uFEFF') {
                output = output.substring(1);
            }
            String diagnostics = new String(stderr, StandardCharsets.UTF_8).trim();
            if (process.exitValue() != 0) {
                String message = diagnostics.isEmpty() ? output.trim() : diagnostics;
                if (message.length() > 8000) {
                    message = message.substring(0, 8000);
                }
                throw new IOException("ComTrace exited with code " + process.exitValue() + ": " + message);
            }
            if (output.isBlank()) {
                throw new IOException("ComTrace completed without writing an analysis JSON document to stdout."
                    + (diagnostics.isEmpty() ? "" : System.lineSeparator() + diagnostics));
            }
            return output;
        }
        catch (InterruptedException exception) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
            throw exception;
        }
        finally {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
            readers.shutdownNow();
        }
    }

    private static byte[] get(Future<byte[]> future) throws IOException, InterruptedException {
        try {
            return future.get(30, TimeUnit.SECONDS);
        }
        catch (ExecutionException exception) {
            Throwable cause = exception.getCause();
            throw new IOException("Unable to read ComTrace process output: " + cause.getMessage(), cause);
        }
        catch (java.util.concurrent.TimeoutException exception) {
            throw new IOException("Timed out while collecting ComTrace process output.", exception);
        }
    }

    private static byte[] readBounded(InputStream input, int limit) throws IOException {
        try (InputStream stream = input; ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int total = 0;
            int count;
            while ((count = stream.read(buffer)) != -1) {
                total += count;
                if (total > limit) {
                    throw new IOException("ComTrace process output exceeded the configured size limit.");
                }
                output.write(buffer, 0, count);
            }
            return output.toByteArray();
        }
    }
}
