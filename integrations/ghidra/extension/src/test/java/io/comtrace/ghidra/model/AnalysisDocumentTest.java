package io.comtrace.ghidra.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

class AnalysisDocumentTest {
    @Test
    void indexesAndSummarizesImportedEntities() throws Exception {
        try (InputStream input = getClass().getResourceAsStream("/fixtures/analysis-v1.json")) {
            if (input == null) throw new IllegalStateException("Fixture is missing");
            AnalysisDocument document = AnalysisDocument.parse(
                new String(input.readAllBytes(), StandardCharsets.UTF_8));
            assertEquals(3, document.entities().size());
            assertEquals("FixtureExport", document.displayName(document.findEntity("export-1")));
            assertTrue(document.summary().contains("binary_module: 1"));
        }
    }
}
