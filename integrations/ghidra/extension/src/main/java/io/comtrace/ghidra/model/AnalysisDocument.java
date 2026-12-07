package io.comtrace.ghidra.model;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

public final class AnalysisDocument {
    public static final long MAX_DOCUMENT_BYTES = 64L * 1024L * 1024L;

    private static final Gson PRETTY_GSON = new GsonBuilder().setPrettyPrinting().create();

    private final JsonObject root;
    private final List<JsonObject> sources;
    private final List<JsonObject> entities;
    private final List<JsonObject> relationships;
    private final List<JsonObject> evidence;

    private AnalysisDocument(JsonObject root) {
        this.root = root;
        sources = objectViews(root.getAsJsonArray("sources"));
        entities = objectViews(root.getAsJsonArray("entities"));
        relationships = objectViews(root.getAsJsonArray("relationships"));
        evidence = objectViews(root.getAsJsonArray("evidence"));
    }

    public static AnalysisDocument read(Path path) throws IOException, AnalysisValidationException {
        long size = Files.size(path);
        if (size > MAX_DOCUMENT_BYTES) {
            throw new IOException("Analysis JSON exceeds the 64 MiB import limit.");
        }
        byte[] bytes = Files.readAllBytes(path);
        return parse(new String(bytes, StandardCharsets.UTF_8));
    }

    public static AnalysisDocument parse(String json) throws AnalysisValidationException {
        if (json == null || json.isBlank()) {
            throw new AnalysisValidationException(List.of("Analysis JSON is empty"));
        }
        String text = json.startsWith("\uFEFF") ? json.substring(1) : json;
        if (text.getBytes(StandardCharsets.UTF_8).length > MAX_DOCUMENT_BYTES) {
            throw new AnalysisValidationException(List.of("Analysis JSON exceeds the 64 MiB import limit"));
        }
        JsonElement parsed;
        try {
            parsed = JsonParser.parseString(text);
        }
        catch (JsonParseException exception) {
            throw new AnalysisValidationException(List.of("Invalid JSON: " + exception.getMessage()));
        }
        if (parsed == null || !parsed.isJsonObject()) {
            throw new AnalysisValidationException(List.of("The analysis document root must be a JSON object"));
        }
        JsonObject root = parsed.getAsJsonObject();
        AnalysisValidator.validate(root);
        return new AnalysisDocument(root);
    }

    public String schemaId() {
        return root.get("schema_id").getAsString();
    }

    public int schemaVersion() {
        return root.get("schema_version").getAsInt();
    }

    public String documentId() {
        return root.get("document_id").getAsString();
    }

    public JsonObject rootCopy() {
        return root.deepCopy();
    }

    public List<JsonObject> sources() {
        return sources;
    }

    public List<JsonObject> entities() {
        return entities;
    }

    public List<JsonObject> relationships() {
        return relationships;
    }

    public List<JsonObject> evidence() {
        return evidence;
    }

    public JsonObject findEntity(String entityId) {
        if (entityId == null) return null;
        for (JsonObject entity : entities) {
            if (entityId.equals(string(entity, "entity_id"))) return entity;
        }
        return null;
    }

    public JsonObject findEvidence(String evidenceId) {
        if (evidenceId == null) return null;
        for (JsonObject item : evidence) {
            if (evidenceId.equals(string(item, "evidence_id"))) return item;
        }
        return null;
    }

    public String displayName(JsonObject entity) {
        JsonObject identity = entity.has("identity") && entity.get("identity").isJsonObject()
            ? entity.getAsJsonObject("identity") : new JsonObject();
        for (String key : List.of("name", "module_name", "symbol_name", "clsid", "iid",
                "ipid", "guid", "image_path", "label", "object_id", "rva")) {
            String value = string(identity, key);
            if (value != null && !value.isBlank()) return value;
        }
        String type = string(entity, "type");
        String id = string(entity, "entity_id");
        return (type == null ? "entity" : type) + " (" + (id == null ? "?" : id) + ")";
    }

    public String pretty(JsonObject object) {
        return PRETTY_GSON.toJson(object);
    }

    public String summary() {
        StringBuilder text = new StringBuilder();
        text.append("ComTrace Analysis Document").append(System.lineSeparator());
        text.append("Schema: ").append(schemaId()).append(" v").append(schemaVersion()).append(System.lineSeparator());
        text.append("Document ID: ").append(documentId()).append(System.lineSeparator());
        text.append("Sources: ").append(sources.size()).append(System.lineSeparator());
        text.append("Entities: ").append(entities.size()).append(System.lineSeparator());
        text.append("Relationships: ").append(relationships.size()).append(System.lineSeparator());
        text.append("Evidence records: ").append(evidence.size()).append(System.lineSeparator()).append(System.lineSeparator());
        appendCounts(text, "Entity types", entities, "type");
        appendCounts(text, "Relationship types", relationships, "type");
        return text.toString();
    }

    public static String string(JsonObject object, String property) {
        if (object == null || !object.has(property) || object.get(property).isJsonNull()) return null;
        JsonElement element = object.get(property);
        return element.isJsonPrimitive() ? element.getAsString() : null;
    }

    public static String nestedString(JsonObject object, String parent, String property) {
        if (object == null || !object.has(parent) || !object.get(parent).isJsonObject()) return null;
        return string(object.getAsJsonObject(parent), property);
    }

    private static List<JsonObject> objectViews(JsonArray array) {
        ArrayList<JsonObject> result = new ArrayList<>(array.size());
        for (JsonElement element : array) {
            result.add(element.getAsJsonObject());
        }
        return Collections.unmodifiableList(result);
    }

    private static void appendCounts(
            StringBuilder output,
            String heading,
            List<JsonObject> items,
            String key) {
        output.append(heading).append(':').append(System.lineSeparator());
        Map<String, Integer> counts = new TreeMap<>();
        for (JsonObject item : items) {
            String value = string(item, key);
            counts.merge(value == null ? "unknown" : value, 1, Integer::sum);
        }
        for (Map.Entry<String, Integer> entry : counts.entrySet()) {
            output.append("  ").append(entry.getKey()).append(": ")
                .append(entry.getValue()).append(System.lineSeparator());
        }
        if (counts.isEmpty()) output.append("  none").append(System.lineSeparator());
        output.append(System.lineSeparator());
    }
}
