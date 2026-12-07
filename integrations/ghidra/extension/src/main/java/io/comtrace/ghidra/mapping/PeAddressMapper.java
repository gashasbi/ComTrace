package io.comtrace.ghidra.mapping;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.listing.Program;
import io.comtrace.ghidra.model.AnalysisDocument;

public final class PeAddressMapper {
    public record Mapping(String entityId, String label, long rva, Address address, String description) {
    }

    public record MappingResult(String message, List<Mapping> mappings) {
        public MappingResult {
            mappings = List.copyOf(mappings);
        }
    }

    private PeAddressMapper() {
    }

    public static MappingResult build(AnalysisDocument document, Program program) {
        if (document == null || program == null) {
            return new MappingResult("An analysis document and an active Ghidra program are required.", List.of());
        }
        String executablePath = program.getExecutablePath();
        if (executablePath == null || executablePath.isBlank()) {
            return new MappingResult("The active Ghidra program has no recorded executable path.", List.of());
        }

        List<JsonObject> matchingSources = new ArrayList<>();
        for (JsonObject source : document.sources()) {
            if ("pe".equals(AnalysisDocument.string(source, "kind")) &&
                    sameFile(AnalysisDocument.string(source, "locator"), executablePath)) {
                matchingSources.add(source);
            }
        }
        if (matchingSources.size() != 1) {
            String message;
            if (matchingSources.isEmpty()) {
                List<String> peSourceDetails = new ArrayList<>();
                for (JsonObject source : document.sources()) {
                    if (!"pe".equals(AnalysisDocument.string(source, "kind"))) continue;
                    String sourceId = AnalysisDocument.string(source, "source_id");
                    String locator = AnalysisDocument.string(source, "locator");
                    peSourceDetails.add("source_id=" + quoted(sourceId) +
                        ", locator=" + quoted(locator) +
                        ", normalized=" + quoted(normalizePath(locator)));
                }
                message = "No PE source matched the active Ghidra program. " +
                    "Program.getExecutablePath()=" + quoted(executablePath) +
                    " (normalized=" + quoted(normalizePath(executablePath)) +
                    ", length=" + executablePath.length() + "). " +
                    "PE sources in the loaded analysis: " +
                    (peSourceDetails.isEmpty() ? "(none)" : String.join("; ", peSourceDetails));
            }
            else {
                message = "More than one PE source matches the active Ghidra program; mapping was refused.";
            }
            return new MappingResult(message, List.of());
        }

        String sourceId = AnalysisDocument.string(matchingSources.get(0), "source_id");
        Map<String, JsonObject> evidenceById = indexById(document.evidence(), "evidence_id");
        List<JsonObject> modules = new ArrayList<>();
        for (JsonObject entity : document.entities()) {
            if ("binary_module".equals(AnalysisDocument.string(entity, "type")) &&
                    entityUsesSource(entity, evidenceById, sourceId)) {
                modules.add(entity);
            }
        }
        if (modules.size() != 1) {
            return new MappingResult(
                modules.isEmpty()
                    ? "No binary_module entity is backed by the matching PE source."
                    : "The matching PE source describes multiple binary modules; mapping was refused.",
                List.of());
        }

        JsonObject module = modules.get(0);
        String moduleId = AnalysisDocument.string(module, "entity_id");
        long imageSize = parseUnsigned(AnalysisDocument.nestedString(module, "attributes", "size_of_image"));
        if (imageSize <= 0) {
            return new MappingResult("The PE image does not provide a valid SizeOfImage.", List.of());
        }

        Map<String, JsonObject> entitiesById = indexById(document.entities(), "entity_id");
        ArrayList<Mapping> mappings = new ArrayList<>();
        Set<String> unique = new HashSet<>();

        addMapping(mappings, unique, program, moduleId, "ComTrace_EntryPoint",
            AnalysisDocument.nestedString(module, "identity", "entry_point_rva"),
            imageSize, "PE entry-point RVA");

        for (JsonObject relationship : document.relationships()) {
            if (!moduleId.equals(AnalysisDocument.string(relationship, "source_entity_id"))) continue;
            String relationshipType = AnalysisDocument.string(relationship, "type");
            String targetId = AnalysisDocument.string(relationship, "target_entity_id");
            JsonObject target = entitiesById.get(targetId);
            if (target == null) continue;

            if ("binary_module_has_export".equals(relationshipType) &&
                    "binary_export".equals(AnalysisDocument.string(target, "type"))) {
                if ("true".equalsIgnoreCase(AnalysisDocument.nestedString(target, "attributes", "is_forwarder"))) {
                    continue;
                }
                String name = AnalysisDocument.nestedString(target, "identity", "name");
                String ordinal = AnalysisDocument.nestedString(target, "identity", "ordinal");
                String suffix = sanitize(name == null || name.isBlank() ? "Ordinal_" + ordinal : name);
                addMapping(mappings, unique, program, targetId, "ComTrace_Export_" + suffix,
                    AnalysisDocument.nestedString(target, "identity", "function_rva"),
                    imageSize, "PE export");
            }
            else if ("binary_module_contains_section".equals(relationshipType) &&
                    "binary_section".equals(AnalysisDocument.string(target, "type"))) {
                String name = AnalysisDocument.nestedString(target, "identity", "name");
                addMapping(mappings, unique, program, targetId, "ComTrace_Section_" + sanitize(name),
                    AnalysisDocument.nestedString(target, "identity", "virtual_address"),
                    imageSize, "PE section start");
            }
            else if ("binary_module_has_tls_callback".equals(relationshipType) &&
                    "binary_tls_callback".equals(AnalysisDocument.string(target, "type"))) {
                String rva = AnalysisDocument.nestedString(target, "identity", "rva");
                addMapping(mappings, unique, program, targetId,
                    "ComTrace_TLS_Callback_" + Long.toHexString(parseUnsigned(rva)).toUpperCase(Locale.ROOT),
                    rva, imageSize, "Static PE TLS callback address; execution is not established");
            }
        }

        return new MappingResult(
            "Matched PE source: " + executablePath + ". " + mappings.size() +
                " supported static address(es) are inside the active program memory.",
            mappings);
    }

    private static String quoted(String value) {
        if (value == null) return "<null>";
        return "\"" + value.replace("\\", "\\\\")
            .replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t") + "\"";
    }

    public static boolean sameFile(String left, String right) {
        if (left == null || right == null || left.isBlank() || right.isBlank()) return false;
        return normalizePath(left).equalsIgnoreCase(normalizePath(right));
    }

    public static long parseUnsigned(String value) {
        if (value == null || value.isBlank()) return -1L;
        try {
            long parsed = Long.parseUnsignedLong(value);
            return parsed < 0 ? -1L : parsed;
        }
        catch (NumberFormatException exception) {
            return -1L;
        }
    }

    private static String normalizePath(String value) {
        String slashPath = value.replace('\\', '/');
        try {
            Path path = Path.of(slashPath).normalize();
            if (path.isAbsolute()) return path.toFile().getCanonicalPath().replace('\\', '/');
            return path.toString().replace('\\', '/');
        }
        catch (Exception exception) {
            return slashPath;
        }
    }

    private static void addMapping(
            List<Mapping> output,
            Set<String> unique,
            Program program,
            String entityId,
            String label,
            String rvaText,
            long imageSize,
            String description) {
        long rva = parseUnsigned(rvaText);
        if (rva <= 0 || rva >= imageSize || label.length() > 120) return;
        try {
            Address address = program.getImageBase().addNoWrap(rva);
            if (!program.getMemory().contains(address)) return;
            String key = label + "@" + address;
            if (unique.add(key)) output.add(new Mapping(entityId, label, rva, address, description));
        }
        catch (AddressOverflowException exception) {
        }
    }

    private static boolean entityUsesSource(
            JsonObject entity,
            Map<String, JsonObject> evidenceById,
            String sourceId) {
        if (!entity.has("evidence_ids") || !entity.get("evidence_ids").isJsonArray()) return false;
        JsonArray ids = entity.getAsJsonArray("evidence_ids");
        for (int i = 0; i < ids.size(); i++) {
            JsonObject evidence = evidenceById.get(ids.get(i).getAsString());
            if (evidence == null || !evidence.has("source_references") ||
                    !evidence.get("source_references").isJsonArray()) continue;
            JsonArray references = evidence.getAsJsonArray("source_references");
            for (int j = 0; j < references.size(); j++) {
                JsonObject reference = references.get(j).getAsJsonObject();
                if (sourceId.equals(AnalysisDocument.string(reference, "source_id"))) return true;
            }
        }
        return false;
    }

    private static Map<String, JsonObject> indexById(List<JsonObject> items, String idProperty) {
        HashMap<String, JsonObject> result = new HashMap<>();
        for (JsonObject item : items) {
            String id = AnalysisDocument.string(item, idProperty);
            if (id != null) result.put(id, item);
        }
        return result;
    }

    private static String sanitize(String value) {
        if (value == null || value.isBlank()) return "Unnamed";
        String cleaned = value.replaceAll("[^A-Za-z0-9_]", "_");
        return cleaned.length() > 72 ? cleaned.substring(0, 72) : cleaned;
    }
}
