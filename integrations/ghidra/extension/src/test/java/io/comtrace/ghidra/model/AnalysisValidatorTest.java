package io.comtrace.ghidra.model;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

class AnalysisValidatorTest {
    private String fixture() throws Exception {
        try (InputStream input = getClass().getResourceAsStream("/fixtures/analysis-v1.json")) {
            if (input == null) throw new IllegalStateException("Fixture is missing");
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test
    void acceptsSchemaVersionOneAndResolvedReferences() throws Exception {
        assertDoesNotThrow(() -> AnalysisDocument.parse(fixture()));
    }

    @Test
    void acceptsOptionalSourceArchitectureAndEntityEvidenceIdsWhenAbsent() throws Exception {
        String withoutOptionalValues = fixture()
            .replace(", \"architecture\": \"x64\"", "")
            .replace(", \"evidence_ids\": [\"ev-module\"]", "");
        assertDoesNotThrow(() -> AnalysisDocument.parse(withoutOptionalValues));
    }

    @Test
    void rejectsUnsupportedSchemaVersion() throws Exception {
        String invalid = fixture().replace("\"schema_version\": 1", "\"schema_version\": 2");
        AnalysisValidationException exception =
            assertThrows(AnalysisValidationException.class, () -> AnalysisDocument.parse(invalid));
        assertTrue(exception.getMessage().contains("version 1"));
    }

    @Test
    void rejectsDanglingRelationshipEndpoints() throws Exception {
        String invalid = fixture().replace("\"target_entity_id\": \"export-1\"",
            "\"target_entity_id\": \"missing-entity\"");
        AnalysisValidationException exception =
            assertThrows(AnalysisValidationException.class, () -> AnalysisDocument.parse(invalid));
        assertTrue(exception.getMessage().contains("unknown target_entity_id"));
    }

    @Test
    void rejectsDanglingSourceReferences() throws Exception {
        String invalid = fixture().replace(
            "\"source_references\": [{\"source_id\": \"pe-source\"}]",
            "\"source_references\": [{\"source_id\": \"missing-source\"}]");
        AnalysisValidationException exception =
            assertThrows(AnalysisValidationException.class, () -> AnalysisDocument.parse(invalid));
        assertTrue(exception.getMessage().contains("unknown source_id"));
    }
}
