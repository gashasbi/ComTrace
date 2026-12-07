package io.comtrace.ghidra.model;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

public final class AnalysisValidator {
    private static final int MAX_PROBLEMS = 50;
    private static final Set<String> SOURCE_KINDS = Set.of(
        "etl", "ctra", "pe", "registry", "runtime_instrumentation", "other");
    private static final Set<String> ENTITY_TYPES = Set.of(
        "process", "thread", "activity", "call", "com_object", "clsid", "iid", "ipid",
        "rpc_call", "rpc_interface", "dde_conversation", "dde_transaction", "dde_callback",
        "ole_operation", "binary_module", "binary_import", "binary_section", "binary_export",
        "binary_resource", "binary_tls_directory", "binary_tls_callback",
        "binary_load_configuration", "binary_debug_entry", "runtime_module_event",
        "trace_comparison", "trace_event_type_diff", "trace_object_diff",
        "trace_lifetime_object_diff", "registry_activation");
    private static final Set<String> RELATIONSHIP_TYPES = Set.of(
        "process_owns_thread", "process_calls_process", "thread_initiates_call",
        "call_targets_thread", "thread_has_activity", "activity_related_to", "call_has_activity",
        "process_owns_object", "process_owns_lifetime_object", "lifetime_object_has_clsid",
        "lifetime_object_exposes_iid", "lifetime_object_has_activity", "call_uses_object",
        "object_has_clsid", "object_has_ipid", "ipid_supports_iid",
        "lifetime_object_maps_to_native_object", "process_owns_rpc_call",
        "thread_initiates_rpc_call", "rpc_call_has_activity", "rpc_call_uses_interface",
        "rpc_call_correlates_with_rpc_call", "process_completes_rpc_call",
        "thread_completes_rpc_call", "process_owns_dde_conversation",
        "process_owns_dde_transaction", "thread_initiates_dde_transaction",
        "dde_transaction_in_conversation", "dde_transaction_has_correlation",
        "dde_transaction_exchanges_with", "dde_conversation_correlates_with",
        "process_owns_ole_operation", "thread_initiates_ole_operation",
        "ole_operation_has_activity", "object_exposes_iid", "ole_operation_uses_data_object",
        "rpc_call_correlates_with_com_call", "process_observes_ole_operation",
        "thread_completes_ole_operation", "process_owns_dde_callback",
        "thread_receives_dde_callback", "dde_callback_has_correlation",
        "binary_module_has_import", "binary_import_matches_runtime_module_candidate",
        "binary_module_contains_section", "binary_module_has_export", "binary_module_has_resource",
        "binary_module_has_tls_directory", "binary_module_has_tls_callback",
        "binary_module_has_load_configuration", "binary_module_has_debug_entry",
        "process_observes_runtime_module", "other");
    private static final Set<String> EVIDENCE_KINDS = Set.of(
        "raw_observation", "decoded_field", "instrumentation_observation",
        "static_metadata", "correlation_result", "comparison_result");
    private static final Set<String> CLOCK_DOMAINS = Set.of(
        "etw_qpc", "system_time", "etw_cpu_cycle", "file_time", "unknown");

    private AnalysisValidator() {
    }

    public static void validate(JsonObject document) throws AnalysisValidationException {
        ArrayList<String> problems = new ArrayList<>();
        if (!"comtrace.analysis".equals(text(document, "schema_id"))) {
            add(problems, "schema_id must be comtrace.analysis");
        }
        if (!numberEquals(document, "schema_version", 1)) {
            add(problems, "Only comtrace.analysis schema version 1 is supported");
        }
        requireText(document, "document_id", "document_id", problems);
        validateTimestamp(document.get("created_at"), "created_at", problems);
        if (document.has("extensions") && !document.get("extensions").isJsonObject()) {
            add(problems, "extensions must be an object");
        }

        JsonArray sources = array(document, "sources", "sources", problems);
        JsonArray entities = array(document, "entities", "entities", problems);
        JsonArray relationships = array(document, "relationships", "relationships", problems);
        JsonArray evidence = array(document, "evidence", "evidence", problems);

        Set<String> sourceIds = new HashSet<>();
        Set<String> entityIds = new HashSet<>();
        Set<String> evidenceIds = new HashSet<>();

        collectIds(sources, "source_id", "sources", sourceIds, problems);
        collectIds(entities, "entity_id", "entities", entityIds, problems);
        collectIds(relationships, "relationship_id", "relationships", new HashSet<>(), problems);
        collectIds(evidence, "evidence_id", "evidence", evidenceIds, problems);

        for (int i = 0; i < sources.size(); i++) {
            JsonObject item = objectAt(sources, i);
            if (item == null) {
                add(problems, "sources[" + i + "] must be an object");
                continue;
            }
            requireEnum(item, "kind", SOURCE_KINDS, "sources[" + i + "].kind", problems);
            if (item.has("architecture")) {
                requireEnum(item, "architecture", Set.of("x86", "x64", "arm64", "unknown"),
                    "sources[" + i + "].architecture", problems);
            }
            if (item.has("content_hash")) {
                JsonObject hash = object(item.get("content_hash"));
                if (hash == null) {
                    add(problems, "sources[" + i + "].content_hash must be an object");
                }
                else {
                    requireText(hash, "algorithm", "sources[" + i + "].content_hash.algorithm", problems);
                    requireText(hash, "value", "sources[" + i + "].content_hash.value", problems);
                }
            }
            checkStringMap(item, "metadata", "sources[" + i + "].metadata", problems);
            checkOptionalString(item, "locator", "sources[" + i + "].locator", problems);
        }

        for (int i = 0; i < evidence.size(); i++) {
            JsonObject item = objectAt(evidence, i);
            if (item == null) {
                add(problems, "evidence[" + i + "] must be an object");
                continue;
            }
            requireEnum(item, "kind", EVIDENCE_KINDS, "evidence[" + i + "].kind", problems);
            JsonArray references = array(item, "source_references",
                "evidence[" + i + "].source_references", problems);
            if (references.isEmpty()) {
                add(problems, "evidence[" + i + "].source_references must not be empty");
            }
            for (int j = 0; j < references.size(); j++) {
                JsonObject reference = objectAt(references, j);
                if (reference == null) {
                    add(problems, "evidence[" + i + "].source_references[" + j + "] must be an object");
                    continue;
                }
                String sourceId = text(reference, "source_id");
                if (sourceId == null || !sourceIds.contains(sourceId)) {
                    add(problems, "evidence[" + i + "] references unknown source_id: " + sourceId);
                }
                if (reference.has("timestamp")) {
                    validateTimestamp(reference.get("timestamp"),
                        "evidence[" + i + "].source_references[" + j + "].timestamp", problems);
                }
            }
            if (item.has("decoder")) {
                JsonObject decoder = object(item.get("decoder"));
                if (decoder == null) {
                    add(problems, "evidence[" + i + "].decoder must be an object");
                }
                else {
                    requireText(decoder, "name", "evidence[" + i + "].decoder.name", problems);
                    requireText(decoder, "version", "evidence[" + i + "].decoder.version", problems);
                }
            }
            checkOptionalString(item, "observed_value", "evidence[" + i + "].observed_value", problems);
            checkOptionalString(item, "notes", "evidence[" + i + "].notes", problems);
        }

        for (int i = 0; i < entities.size(); i++) {
            JsonObject item = objectAt(entities, i);
            if (item == null) {
                add(problems, "entities[" + i + "] must be an object");
                continue;
            }
            requireEnum(item, "type", ENTITY_TYPES, "entities[" + i + "].type", problems);
            checkStringMap(item, "identity", "entities[" + i + "].identity", problems);
            checkStringMap(item, "attributes", "entities[" + i + "].attributes", problems);
            if (item.has("evidence_ids")) {
                checkReferences(item, "evidence_ids", evidenceIds, "entities[" + i + "]", false, problems);
            }
        }

        for (int i = 0; i < relationships.size(); i++) {
            JsonObject item = objectAt(relationships, i);
            if (item == null) {
                add(problems, "relationships[" + i + "] must be an object");
                continue;
            }
            String source = text(item, "source_entity_id");
            String target = text(item, "target_entity_id");
            if (source == null || !entityIds.contains(source)) {
                add(problems, "relationships[" + i + "] references unknown source_entity_id: " + source);
            }
            if (target == null || !entityIds.contains(target)) {
                add(problems, "relationships[" + i + "] references unknown target_entity_id: " + target);
            }
            requireEnum(item, "type", RELATIONSHIP_TYPES, "relationships[" + i + "].type", problems);
            requireEnum(item, "state", Set.of("observed", "inferred", "candidate", "ambiguous"),
                "relationships[" + i + "].state", problems);
            requireEnum(item, "confidence", Set.of("high", "medium", "low", "unknown"),
                "relationships[" + i + "].confidence", problems);
            checkStringMap(item, "attributes", "relationships[" + i + "].attributes", problems);
            checkReferences(item, "evidence_ids", evidenceIds, "relationships[" + i + "]", true, problems);
        }

        if (!problems.isEmpty()) {
            throw new AnalysisValidationException(problems);
        }
    }

    private static void collectIds(
            JsonArray array,
            String property,
            String label,
            Set<String> destination,
            ArrayList<String> problems) {
        for (int i = 0; i < array.size(); i++) {
            JsonObject item = objectAt(array, i);
            if (item == null) {
                add(problems, label + "[" + i + "] must be an object");
                continue;
            }
            String value = text(item, property);
            if (value == null || value.isBlank()) {
                add(problems, label + "[" + i + "]." + property + " is required");
            }
            else if (!destination.add(value)) {
                add(problems, "Duplicate " + property + ": " + value);
            }
        }
    }

    private static void checkReferences(
            JsonObject item,
            String property,
            Set<String> knownIds,
            String label,
            boolean requiredNonEmpty,
            ArrayList<String> problems) {
        JsonArray references = array(item, property, label + "." + property, problems);
        if (requiredNonEmpty && references.isEmpty()) {
            add(problems, label + "." + property + " must not be empty");
        }
        Set<String> unique = new HashSet<>();
        for (JsonElement element : references) {
            if (!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString()) {
                add(problems, label + "." + property + " must contain strings");
                continue;
            }
            String id = element.getAsString();
            if (!unique.add(id)) {
                add(problems, label + "." + property + " must not contain duplicates");
            }
            if (!knownIds.contains(id)) {
                add(problems, label + " references unknown " + property + " value: " + id);
            }
        }
    }

    private static void checkStringMap(
            JsonObject item,
            String property,
            String label,
            ArrayList<String> problems) {
        if (!item.has(property)) return;
        JsonObject map = object(item.get(property));
        if (map == null) {
            add(problems, label + " must be an object");
            return;
        }
        for (Map.Entry<String, JsonElement> entry : map.entrySet()) {
            JsonElement value = entry.getValue();
            if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()) {
                add(problems, label + "." + entry.getKey() + " must be a string");
            }
        }
    }

    private static void checkOptionalString(
            JsonObject item,
            String property,
            String label,
            ArrayList<String> problems) {
        if (item.has(property) &&
                (!item.get(property).isJsonPrimitive() || !item.getAsJsonPrimitive(property).isString())) {
            add(problems, label + " must be a string");
        }
    }

    private static void validateTimestamp(JsonElement value, String label, ArrayList<String> problems) {
        JsonObject timestamp = object(value);
        if (timestamp == null) {
            add(problems, label + " must be an object");
            return;
        }
        if (!isInteger(timestamp.get("value"))) {
            add(problems, label + ".value must be an integer");
        }
        requireEnum(timestamp, "clock_domain", CLOCK_DOMAINS, label + ".clock_domain", problems);
        if (timestamp.has("frequency") &&
                (!isInteger(timestamp.get("frequency")) || integerValue(timestamp.get("frequency")) <= 0)) {
            add(problems, label + ".frequency must be a positive integer");
        }
    }

    private static boolean isInteger(JsonElement element) {
        if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber()) {
            return false;
        }
        try {
            element.getAsBigDecimal().longValueExact();
            return true;
        }
        catch (ArithmeticException | NumberFormatException exception) {
            return false;
        }
    }

    private static long integerValue(JsonElement element) {
        if (!isInteger(element)) return -1;
        try {
            return element.getAsLong();
        }
        catch (NumberFormatException exception) {
            return -1;
        }
    }

    private static void requireEnum(
            JsonObject item,
            String property,
            Set<String> allowed,
            String label,
            ArrayList<String> problems) {
        String value = text(item, property);
        if (value == null || !allowed.contains(value)) {
            add(problems, label + " is missing or not supported");
        }
    }

    private static void requireText(
            JsonObject item,
            String property,
            String label,
            ArrayList<String> problems) {
        String value = text(item, property);
        if (value == null || value.isBlank()) {
            add(problems, label + " is required");
        }
    }

    private static JsonArray array(
            JsonObject item,
            String property,
            String label,
            ArrayList<String> problems) {
        JsonElement element = item.get(property);
        if (element == null || !element.isJsonArray()) {
            add(problems, label + " must be an array");
            return new JsonArray();
        }
        return element.getAsJsonArray();
    }

    private static JsonObject objectAt(JsonArray array, int index) {
        return object(array.get(index));
    }

    private static JsonObject object(JsonElement element) {
        return element != null && element.isJsonObject() ? element.getAsJsonObject() : null;
    }

    private static String text(JsonObject item, String property) {
        if (item == null || !item.has(property)) return null;
        JsonElement element = item.get(property);
        if (element == null || !element.isJsonPrimitive()) return null;
        JsonPrimitive primitive = element.getAsJsonPrimitive();
        return primitive.isString() ? primitive.getAsString() : null;
    }

    private static boolean numberEquals(JsonObject item, String property, int expected) {
        if (!item.has(property) || !item.get(property).isJsonPrimitive()) return false;
        JsonPrimitive primitive = item.getAsJsonPrimitive(property);
        if (!primitive.isNumber()) return false;
        try {
            return primitive.getAsBigDecimal().intValueExact() == expected;
        }
        catch (ArithmeticException | NumberFormatException exception) {
            return false;
        }
    }

    private static void add(ArrayList<String> problems, String message) {
        if (problems.size() < MAX_PROBLEMS) problems.add(message);
    }
}
