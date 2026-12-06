package io.comtrace.ghidra.model;

import java.util.List;

public final class AnalysisValidationException extends Exception {
    private final List<String> problems;

    public AnalysisValidationException(List<String> problems) {
        super(String.join(System.lineSeparator(), problems));
        this.problems = List.copyOf(problems);
    }

    public List<String> getProblems() {
        return problems;
    }
}
