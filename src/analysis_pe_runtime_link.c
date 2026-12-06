#include "analysis_adapters.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    const char *evidence_id;
    const char *source_id;
} SOURCE_REFERENCE_INDEX;

static const char *get_identity_value(
    const COMTRACE_ANALYSIS_ENTITY *entity,
    const char *key
)
{
    size_t index;

    if (entity == NULL || key == NULL ||
        (entity->identity_count != 0U && entity->identity == NULL)) {
        return NULL;
    }
    for (index = 0U; index < entity->identity_count; ++index) {
        if (entity->identity[index].key != NULL &&
            strcmp(entity->identity[index].key, key) == 0) {
            return entity->identity[index].value;
        }
    }
    return NULL;
}

static const char *get_attribute_value(
    const COMTRACE_ANALYSIS_ENTITY *entity,
    const char *key
)
{
    size_t index;

    if (entity == NULL || key == NULL ||
        (entity->attribute_count != 0U && entity->attributes == NULL)) {
        return NULL;
    }
    for (index = 0U; index < entity->attribute_count; ++index) {
        if (entity->attributes[index].key != NULL &&
            strcmp(entity->attributes[index].key, key) == 0) {
            return entity->attributes[index].value;
        }
    }
    return NULL;
}

static int compare_source_reference_index(const void *left, const void *right)
{
    const SOURCE_REFERENCE_INDEX *a = (const SOURCE_REFERENCE_INDEX *)left;
    const SOURCE_REFERENCE_INDEX *b = (const SOURCE_REFERENCE_INDEX *)right;
    int comparison = strcmp(a->evidence_id, b->evidence_id);

    if (comparison != 0) return comparison;
    return strcmp(a->source_id, b->source_id);
}

static int source_reference_exists(
    const SOURCE_REFERENCE_INDEX *index,
    size_t index_count,
    const char *evidence_id,
    const char *source_id
)
{
    size_t low = 0U;
    size_t high = index_count;

    if (index == NULL || evidence_id == NULL || source_id == NULL) return 0;
    while (low < high) {
        size_t middle = low + (high - low) / 2U;
        int comparison = strcmp(index[middle].evidence_id, evidence_id);

        if (comparison == 0) {
            comparison = strcmp(index[middle].source_id, source_id);
        }
        if (comparison == 0) return 1;
        if (comparison < 0) low = middle + 1U;
        else high = middle;
    }
    return 0;
}

static const char *entity_evidence_for_source(
    const COMTRACE_ANALYSIS_ENTITY *entity,
    const char *source_id,
    const SOURCE_REFERENCE_INDEX *source_index,
    size_t source_index_count
)
{
    size_t index;

    if (entity == NULL || source_id == NULL ||
        entity->evidence_count == 0U || entity->evidence_ids == NULL) {
        return NULL;
    }
    for (index = 0U; index < entity->evidence_count; ++index) {
        if (source_reference_exists(source_index, source_index_count,
                entity->evidence_ids[index], source_id)) {
            return entity->evidence_ids[index];
        }
    }
    return NULL;
}

static int entity_has_source(
    const COMTRACE_ANALYSIS_ENTITY *entity,
    const char *source_id,
    const SOURCE_REFERENCE_INDEX *source_index,
    size_t source_index_count
)
{
    return entity_evidence_for_source(
        entity, source_id, source_index, source_index_count) != NULL;
}

static int source_exists(
    const COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *source_id
)
{
    size_t index;

    for (index = 0U; index < document->source_count; ++index) {
        if (document->sources[index].source_id != NULL &&
            strcmp(document->sources[index].source_id, source_id) == 0) {
            return 1;
        }
    }
    return 0;
}

static const char *source_locator(
    const COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *source_id)
{
    size_t index;

    for (index = 0U; index < document->source_count; ++index) {
        if (document->sources[index].source_id != NULL &&
            strcmp(document->sources[index].source_id, source_id) == 0) {
            return document->sources[index].locator;
        }
    }
    return NULL;
}

static unsigned char ascii_lower(unsigned char value)
{
    if (value >= (unsigned char)'A' && value <= (unsigned char)'Z') {
        return (unsigned char)(value + ((unsigned char)'a' - (unsigned char)'A'));
    }
    return value;
}

static unsigned char windows_path_character(unsigned char value)
{
    if (value == (unsigned char)'/') return (unsigned char)'\\';
    return ascii_lower(value);
}

static int windows_path_equal(const char *left, const char *right)
{
    size_t index = 0U;

    if (left == NULL || right == NULL) return 0;
    for (;;) {
        unsigned char left_character =
            windows_path_character((unsigned char)left[index]);
        unsigned char right_character =
            windows_path_character((unsigned char)right[index]);
        if (left_character != right_character) return 0;
        if (left_character == 0U) return 1;
        ++index;
    }
}

static int ascii_equal_ignore_case(const char *left, const char *right)
{
    size_t index = 0U;

    if (left == NULL || right == NULL) return 0;
    while (left[index] != '\0' && right[index] != '\0') {
        if (ascii_lower((unsigned char)left[index]) !=
            ascii_lower((unsigned char)right[index])) {
            return 0;
        }
        ++index;
    }
    return left[index] == '\0' && right[index] == '\0';
}

static int compare_paths(const void *left, const void *right)
{
    const char *a = *(const char *const *)left;
    const char *b = *(const char *const *)right;
    size_t index = 0U;

    while (a[index] != '\0' && b[index] != '\0') {
        unsigned char a_value = windows_path_character((unsigned char)a[index]);
        unsigned char b_value = windows_path_character((unsigned char)b[index]);
        if (a_value != b_value) return a_value < b_value ? -1 : 1;
        ++index;
    }
    if (a[index] == '\0' && b[index] == '\0') return 0;
    return a[index] == '\0' ? -1 : 1;
}

static const char *path_basename(const char *path)
{
    const char *base;
    const char *cursor;

    if (path == NULL || path[0] == '\0') return NULL;
    base = path;
    for (cursor = path; *cursor != '\0'; ++cursor) {
        if (*cursor == '/' || *cursor == '\\') base = cursor + 1;
    }
    return base[0] != '\0' ? base : NULL;
}

static int runtime_event_matches_import(
    const COMTRACE_ANALYSIS_ENTITY *runtime_event,
    const char *runtime_source_id,
    const char *process_id_text,
    const char *generation_text,
    const char *module_name,
    const SOURCE_REFERENCE_INDEX *source_index,
    size_t source_index_count
)
{
    const char *event_type;
    const char *runtime_path;

    if (runtime_event == NULL || runtime_event->type == NULL ||
        strcmp(runtime_event->type, "runtime_module_event") != 0 ||
        !entity_has_source(runtime_event, runtime_source_id,
            source_index, source_index_count)) {
        return 0;
    }

    if (!ascii_equal_ignore_case(
            get_identity_value(runtime_event, "process_id"), process_id_text) ||
        !ascii_equal_ignore_case(
            get_identity_value(runtime_event, "process_generation"), generation_text)) {
        return 0;
    }

    event_type = get_attribute_value(runtime_event, "event_type");
    if (event_type == NULL ||
        (strcmp(event_type, "load") != 0 && strcmp(event_type, "dc_start") != 0)) {
        return 0;
    }

    runtime_path = get_identity_value(runtime_event, "image_path");
    return ascii_equal_ignore_case(path_basename(runtime_path), module_name);
}

static int runtime_event_matches_pe_image(
    const COMTRACE_ANALYSIS_ENTITY *runtime_event,
    const char *runtime_source_id,
    const char *process_id_text,
    const char *generation_text,
    const char *pe_image_path,
    const SOURCE_REFERENCE_INDEX *source_index,
    size_t source_index_count)
{
    const char *event_type;
    const char *runtime_path;

    if (runtime_event == NULL || runtime_event->type == NULL ||
        strcmp(runtime_event->type, "runtime_module_event") != 0 ||
        !entity_has_source(runtime_event, runtime_source_id,
            source_index, source_index_count)) {
        return 0;
    }

    if (!ascii_equal_ignore_case(
            get_identity_value(runtime_event, "process_id"), process_id_text) ||
        !ascii_equal_ignore_case(
            get_identity_value(runtime_event, "process_generation"), generation_text)) {
        return 0;
    }

    event_type = get_attribute_value(runtime_event, "event_type");
    if (event_type == NULL ||
        (strcmp(event_type, "load") != 0 && strcmp(event_type, "dc_start") != 0)) {
        return 0;
    }

    runtime_path = get_identity_value(runtime_event, "image_path");
    return windows_path_equal(runtime_path, pe_image_path);
}

static int relationship_exists(
    const COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *relationship_id
)
{
    size_t index;

    for (index = 0U; index < document->relationship_count; ++index) {
        if (document->relationships[index].relationship_id != NULL &&
            strcmp(document->relationships[index].relationship_id, relationship_id) == 0) {
            return 1;
        }
    }
    return 0;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_link_pe_imports_to_runtime_modules(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *pe_source_id,
    const char *runtime_source_id,
    DWORD process_id,
    ULONGLONG process_generation
)
{
    char process_id_text[32];
    char generation_text[32];
    char process_entity_id[96];
    const char *pe_image_path;
    const char *pe_image_load_evidence_id = NULL;
    const COMTRACE_ANALYSIS_ENTITY *pe_image_runtime_event = NULL;
    SOURCE_REFERENCE_INDEX *source_index = NULL;
    const char **matching_paths = NULL;
    size_t source_index_count = 0U;
    size_t import_index;
    size_t index;
    int count;
    COMTRACE_ANALYSIS_STATUS status = COMTRACE_ANALYSIS_SUCCESS;

    if (document == NULL || pe_source_id == NULL || pe_source_id[0] == '\0' ||
        runtime_source_id == NULL || runtime_source_id[0] == '\0' ||
        process_id == 0U || process_generation == 0ULL ||
        (document->entity_count != 0U && document->entities == NULL) ||
        (document->evidence_count != 0U && document->evidence == NULL) ||
        (document->source_count != 0U && document->sources == NULL) ||
        (document->relationship_count != 0U && document->relationships == NULL)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    if (!source_exists(document, pe_source_id) || !source_exists(document, runtime_source_id)) {
        return COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
    }
    pe_image_path = source_locator(document, pe_source_id);
    if (pe_image_path == NULL || pe_image_path[0] == '\0') {
        return COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
    }

    count = snprintf(process_id_text, sizeof(process_id_text), "%lu", (unsigned long)process_id);
    if (count < 0 || (size_t)count >= sizeof(process_id_text)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    count = snprintf(generation_text, sizeof(generation_text), "%llu",
        (unsigned long long)process_generation);
    if (count < 0 || (size_t)count >= sizeof(generation_text)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    count = snprintf(process_entity_id, sizeof(process_entity_id), "process-%lu-%llu",
        (unsigned long)process_id, (unsigned long long)process_generation);
    if (count < 0 || (size_t)count >= sizeof(process_entity_id)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    for (index = 0U; index < document->evidence_count; ++index) {
        const COMTRACE_ANALYSIS_EVIDENCE *evidence = &document->evidence[index];
        if (evidence->source_reference_count != 0U && evidence->source_references == NULL) {
            status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
            goto cleanup;
        }
        if (evidence->source_reference_count > SIZE_MAX - source_index_count) {
            status = COMTRACE_ANALYSIS_ALLOCATION_FAILED;
            goto cleanup;
        }
        source_index_count += evidence->source_reference_count;
    }

    if (source_index_count != 0U) {
        size_t output_index = 0U;
        if (source_index_count > SIZE_MAX / sizeof(*source_index)) {
            status = COMTRACE_ANALYSIS_ALLOCATION_FAILED;
            goto cleanup;
        }
        source_index = (SOURCE_REFERENCE_INDEX *)calloc(source_index_count, sizeof(*source_index));
        if (source_index == NULL) {
            status = COMTRACE_ANALYSIS_ALLOCATION_FAILED;
            goto cleanup;
        }

        for (index = 0U; index < document->evidence_count; ++index) {
            const COMTRACE_ANALYSIS_EVIDENCE *evidence = &document->evidence[index];
            size_t reference_index;
            if (evidence->evidence_id == NULL) {
                status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
                goto cleanup;
            }
            for (reference_index = 0U;
                reference_index < evidence->source_reference_count;
                ++reference_index) {
                const COMTRACE_ANALYSIS_SOURCE_REFERENCE *reference =
                    &evidence->source_references[reference_index];
                if (reference->source_id == NULL) {
                    status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
                    goto cleanup;
                }
                source_index[output_index].evidence_id = evidence->evidence_id;
                source_index[output_index].source_id = reference->source_id;
                ++output_index;
            }
        }
        qsort(source_index, source_index_count, sizeof(*source_index),
            compare_source_reference_index);
    }

    {
        int process_found = 0;
        for (index = 0U; index < document->entity_count; ++index) {
            const COMTRACE_ANALYSIS_ENTITY *entity = &document->entities[index];
            if (entity->entity_id != NULL &&
                strcmp(entity->entity_id, process_entity_id) == 0 &&
                entity->type != NULL && strcmp(entity->type, "process") == 0 &&
                ascii_equal_ignore_case(get_identity_value(entity, "process_id"), process_id_text) &&
                ascii_equal_ignore_case(get_identity_value(entity, "process_generation"), generation_text) &&
                entity_has_source(entity, runtime_source_id, source_index, source_index_count)) {
                process_found = 1;
                break;
            }
        }
        if (!process_found) {
            status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
            goto cleanup;
        }
    }

    for (index = 0U; index < document->entity_count; ++index) {
        if (runtime_event_matches_pe_image(
                &document->entities[index], runtime_source_id,
                process_id_text, generation_text, pe_image_path,
                source_index, source_index_count)) {
            pe_image_runtime_event = &document->entities[index];
            break;
        }
    }
    if (pe_image_runtime_event == NULL) {
        status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
        goto cleanup;
    }
    pe_image_load_evidence_id = entity_evidence_for_source(
        pe_image_runtime_event, runtime_source_id, source_index, source_index_count);
    if (pe_image_load_evidence_id == NULL) {
        status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
        goto cleanup;
    }

    if (document->entity_count != 0U) {
        if (document->entity_count > SIZE_MAX / sizeof(*matching_paths)) {
            status = COMTRACE_ANALYSIS_ALLOCATION_FAILED;
            goto cleanup;
        }
        matching_paths = (const char **)calloc(document->entity_count, sizeof(*matching_paths));
        if (matching_paths == NULL) {
            status = COMTRACE_ANALYSIS_ALLOCATION_FAILED;
            goto cleanup;
        }
    }

    for (import_index = 0U; import_index < document->entity_count; ++import_index) {
        const COMTRACE_ANALYSIS_ENTITY *import_entity = &document->entities[import_index];
        const char *module_name;
        size_t matching_count = 0U;
        size_t distinct_path_count = 0U;
        size_t runtime_index;

        if (import_entity->type == NULL ||
            strcmp(import_entity->type, "binary_import") != 0 ||
            !entity_has_source(import_entity, pe_source_id, source_index, source_index_count)) {
            continue;
        }

        module_name = get_identity_value(import_entity, "module_name");
        if (module_name == NULL || module_name[0] == '\0') continue;

        for (runtime_index = 0U; runtime_index < document->entity_count; ++runtime_index) {
            const COMTRACE_ANALYSIS_ENTITY *runtime_event = &document->entities[runtime_index];
            if (runtime_event_matches_import(runtime_event, runtime_source_id,
                    process_id_text, generation_text, module_name,
                    source_index, source_index_count)) {
                const char *path = get_identity_value(runtime_event, "image_path");
                if (path != NULL) matching_paths[matching_count++] = path;
            }
        }

        if (matching_count == 0U) continue;
        qsort(matching_paths, matching_count, sizeof(*matching_paths), compare_paths);
        for (runtime_index = 0U; runtime_index < matching_count; ++runtime_index) {
            if (runtime_index == 0U ||
                !windows_path_equal(matching_paths[runtime_index - 1U], matching_paths[runtime_index])) {
                ++distinct_path_count;
            }
        }

        for (runtime_index = 0U; runtime_index < document->entity_count; ++runtime_index) {
            const COMTRACE_ANALYSIS_ENTITY *runtime_event = &document->entities[runtime_index];
            const char *runtime_path;
            const char *event_type;
            const char *import_evidence_id;
            const char *runtime_evidence_id;
            char relationship_id[128];
            char candidate_path_count[32];
            COMTRACE_ANALYSIS_PROPERTY_INPUT attributes[8];
            COMTRACE_ANALYSIS_RELATIONSHIP_INPUT relationship;
            const char *evidence_ids[3];
            int relationship_length;

            if (!runtime_event_matches_import(runtime_event, runtime_source_id,
                    process_id_text, generation_text, module_name,
                    source_index, source_index_count)) {
                continue;
            }
            import_evidence_id = entity_evidence_for_source(
                import_entity, pe_source_id, source_index, source_index_count);
            runtime_evidence_id = entity_evidence_for_source(
                runtime_event, runtime_source_id, source_index, source_index_count);
            if (import_entity->entity_id == NULL || runtime_event->entity_id == NULL ||
                import_evidence_id == NULL || runtime_evidence_id == NULL) {
                status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
                goto cleanup;
            }

            relationship_length = snprintf(relationship_id, sizeof(relationship_id),
                "pe-import-runtime-%zu-%zu", import_index, runtime_index);
            if (relationship_length < 0 ||
                (size_t)relationship_length >= sizeof(relationship_id)) {
                status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                goto cleanup;
            }
            if (relationship_exists(document, relationship_id)) continue;

            runtime_path = get_identity_value(runtime_event, "image_path");
            event_type = get_attribute_value(runtime_event, "event_type");
            if (runtime_path == NULL || event_type == NULL) {
                status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
                goto cleanup;
            }
            count = snprintf(candidate_path_count, sizeof(candidate_path_count), "%zu",
                distinct_path_count);
            if (count < 0 || (size_t)count >= sizeof(candidate_path_count)) {
                status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                goto cleanup;
            }

            attributes[0].key = "process_id";
            attributes[0].value = process_id_text;
            attributes[1].key = "process_generation";
            attributes[1].value = generation_text;
            attributes[2].key = "import_module_name";
            attributes[2].value = module_name;
            attributes[3].key = "runtime_image_path";
            attributes[3].value = runtime_path;
            attributes[4].key = "runtime_event_type";
            attributes[4].value = event_type;
            attributes[5].key = "pe_image_load_event_type";
            attributes[5].value = get_attribute_value(
                pe_image_runtime_event, "event_type");
            attributes[6].key = "match_basis";
            attributes[6].value =
                "exact_pe_path_process_generation_and_case_insensitive_basename";
            attributes[7].key = "candidate_path_count";
            attributes[7].value = candidate_path_count;

            if (attributes[5].value == NULL) {
                status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
                goto cleanup;
            }

            evidence_ids[0] = import_evidence_id;
            evidence_ids[1] = pe_image_load_evidence_id;
            evidence_ids[2] = runtime_evidence_id;
            relationship.relationship_id = relationship_id;
            relationship.source_entity_id = import_entity->entity_id;
            relationship.target_entity_id = runtime_event->entity_id;
            relationship.type = "binary_import_matches_runtime_module_candidate";
            relationship.state = distinct_path_count == 1U ? "candidate" : "ambiguous";
            relationship.confidence = distinct_path_count == 1U ? "medium" : "low";
            relationship.evidence_ids = evidence_ids;
            relationship.evidence_count = 3U;
            relationship.attributes = attributes;
            relationship.attribute_count = 8U;

            status = comtrace_analysis_document_add_relationship(document, &relationship);
            if (status != COMTRACE_ANALYSIS_SUCCESS) goto cleanup;
        }
    }

    status = COMTRACE_ANALYSIS_SUCCESS;

cleanup:
    free(matching_paths);
    free(source_index);
    return status;
}
