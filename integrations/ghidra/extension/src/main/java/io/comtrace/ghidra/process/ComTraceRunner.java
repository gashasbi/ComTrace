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

    record CapturedOutput(byte[] bytes, boolean truncated) {
    }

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
        Future<CapturedOutput> stdoutFuture =
            readers.submit(() -> readBounded(process.getInputStream(), MAX_STDOUT_BYTES));
        Future<CapturedOutput> stderrFuture =
            readers.submit(() -> readBounded(process.getErrorStream(), MAX_STDERR_BYTES));

        try {
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new IOException("ComTrace did not finish within ten minutes.");
            }

            CapturedOutput stdoutCapture = get(stdoutFuture);
            CapturedOutput stderrCapture = get(stderrFuture);
            String output = new String(stdoutCapture.bytes(), StandardCharsets.UTF_8);
            if (!output.isEmpty() && output.charAt(0) == '\uFEFF') {
                output = output.substring(1);
            }
            String diagnostics = new String(stderrCapture.bytes(), StandardCharsets.UTF_8).trim();
            if (stderrCapture.truncated()) {
                diagnostics += (diagnostics.isEmpty() ? "" : System.lineSeparator()) +
                    "[stderr truncated after 4 MiB]";
            }
            if (stdoutCapture.truncated()) {
                throw new IOException("ComTrace stdout exceeded the 64 MiB analysis limit." +
                    (diagnostics.isEmpty() ? "" : System.lineSeparator() + diagnostics));
            }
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

    private static CapturedOutput get(Future<CapturedOutput> future)
            throws IOException, InterruptedException {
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

    static CapturedOutput readBounded(InputStream input, int limit) throws IOException {
        try (InputStream stream = input; ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            long total = 0;
            boolean truncated = false;
            int count;
            while ((count = stream.read(buffer)) != -1) {
                long remaining = (long) limit - total;
                if (remaining > 0) {
                    int retained = (int) Math.min(remaining, count);
                    output.write(buffer, 0, retained);
                }
                if (count > remaining) {
                    truncated = true;
                }
                total += count;
            }
            return new CapturedOutput(output.toByteArray(), truncated);
        }
    }
}
