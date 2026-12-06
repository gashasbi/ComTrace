#include "comtrace_analysis.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int comtrace_analysis_json_validate_object(const char *json);

static char *copy_string(const char *value)
{
    size_t length;
    char *copy;

    if (value == NULL) {
        return NULL;
    }

    length = strlen(value);
    if (length == SIZE_MAX) {
        return NULL;
    }

    copy = (char *)malloc(length + 1U);
    if (copy == NULL) {
        return NULL;
    }

    memcpy(copy, value, length + 1U);
    return copy;
}

static int reserve_items(void **items, size_t *capacity, size_t count, size_t item_size)
{
    size_t next_capacity;
    void *next_items;

    if (count < *capacity) {
        return 1;
    }

    if (item_size == 0U || count == SIZE_MAX) {
        return 0;
    }

    next_capacity = (*capacity == 0U) ? 8U : *capacity;
    while (next_capacity <= count) {
        if (next_capacity > SIZE_MAX / 2U) {
            next_capacity = count + 1U;
            break;
        }
        next_capacity *= 2U;
    }

    if (next_capacity > SIZE_MAX / item_size) {
        return 0;
    }

    next_items = realloc(*items, next_capacity * item_size);
    if (next_items == NULL) {
        return 0;
    }

    *items = next_items;
    *capacity = next_capacity;
    return 1;
}

static int has_text(const char *value)
{
    return value != NULL && value[0] != '\0';
}


static int is_one_of(const char *value, const char *const *allowed, size_t count)
{
    size_t index;
    for (index = 0U; index < count; ++index) {
        if (strcmp(value, allowed[index]) == 0) return 1;
    }
    return 0;
}

static int valid_source_kind(const char *value)
{
    static const char *const allowed[] = {
        "etl", "ctra", "pe", "registry", "runtime_instrumentation", "other"
    };
    return is_one_of(value, allowed, sizeof(allowed) / sizeof(allowed[0]));
}

static int valid_entity_type(const char *value)
{
    static const char *const allowed[] = {
        "process", "thread", "activity", "call", "com_object", "clsid", "iid",
        "ipid", "rpc_call", "rpc_interface", "dde_conversation", "dde_transaction",
        "dde_callback", "ole_operation", "binary_module", "binary_import", "binary_section", "binary_export", "binary_resource", "binary_tls_directory", "binary_tls_callback", "binary_load_configuration", "binary_debug_entry", "runtime_module_event", "trace_comparison", "trace_event_type_diff", "trace_object_diff", "trace_lifetime_object_diff", "registry_activation"
    };
    return is_one_of(value, allowed, sizeof(allowed) / sizeof(allowed[0]));
}

static int valid_relationship_type(const char *value)
{
    static const char *const allowed[] = {
        "process_owns_thread", "process_calls_process", "thread_initiates_call",
        "call_targets_thread", "thread_has_activity", "activity_related_to",
        "call_has_activity", "process_owns_object", "process_owns_lifetime_object",
        "lifetime_object_has_clsid", "lifetime_object_exposes_iid",
        "lifetime_object_has_activity", "call_uses_object", "object_has_clsid",
        "object_has_ipid", "ipid_supports_iid", "lifetime_object_maps_to_native_object",
        "process_owns_rpc_call", "thread_initiates_rpc_call", "rpc_call_has_activity",
        "rpc_call_uses_interface", "rpc_call_correlates_with_rpc_call",
        "process_completes_rpc_call", "thread_completes_rpc_call",
        "process_owns_dde_conversation", "process_owns_dde_transaction",
        "thread_initiates_dde_transaction", "dde_transaction_in_conversation",
        "dde_transaction_has_correlation", "dde_transaction_exchanges_with",
        "dde_conversation_correlates_with", "process_owns_ole_operation",
        "thread_initiates_ole_operation", "ole_operation_has_activity",
        "object_exposes_iid", "ole_operation_uses_data_object",
        "rpc_call_correlates_with_com_call", "process_observes_ole_operation",
        "thread_completes_ole_operation", "process_owns_dde_callback",
        "thread_receives_dde_callback", "dde_callback_has_correlation", "binary_module_has_import", "binary_import_matches_runtime_module_candidate", "binary_module_contains_section", "binary_module_has_export", "binary_module_has_resource", "binary_module_has_tls_directory", "binary_module_has_tls_callback", "binary_module_has_load_configuration", "binary_module_has_debug_entry", "process_observes_runtime_module", "other"
    };
    return is_one_of(value, allowed, sizeof(allowed) / sizeof(allowed[0]));
}

static int valid_relationship_state(const char *value)
{
    static const char *const allowed[] = {
        "observed", "inferred", "candidate", "ambiguous"
    };
    return is_one_of(value, allowed, sizeof(allowed) / sizeof(allowed[0]));
}

static int valid_confidence(const char *value)
{
    static const char *const allowed[] = { "high", "medium", "low", "unknown" };
    return is_one_of(value, allowed, sizeof(allowed) / sizeof(allowed[0]));
}

static int valid_evidence_kind(const char *value)
{
    static const char *const allowed[] = {
        "raw_observation", "decoded_field", "instrumentation_observation",
        "static_metadata", "correlation_result", "comparison_result"
    };
    return is_one_of(value, allowed, sizeof(allowed) / sizeof(allowed[0]));
}

static int contains_id(char *const *ids, size_t count, const char *id)
{
    size_t index;

    for (index = 0U; index < count; ++index) {
        if (strcmp(ids[index], id) == 0) {
            return 1;
        }
    }

    return 0;
}

static void free_properties(COMTRACE_ANALYSIS_PROPERTY *properties, size_t count)
{
    size_t index;
    for (index = 0U; index < count; ++index) {
        free(properties[index].key);
        free(properties[index].value);
    }
    free(properties);
}

static COMTRACE_ANALYSIS_STATUS copy_properties(
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *input,
    size_t count,
    COMTRACE_ANALYSIS_PROPERTY **output)
{
    COMTRACE_ANALYSIS_PROPERTY *items;
    size_t index;

    *output = NULL;
    if (count == 0U) return COMTRACE_ANALYSIS_SUCCESS;
    if (input == NULL || count > SIZE_MAX / sizeof(*items)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    items = (COMTRACE_ANALYSIS_PROPERTY *)calloc(count, sizeof(*items));
    if (items == NULL) return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    for (index = 0U; index < count; ++index) {
        size_t previous;
        if (!has_text(input[index].key) || input[index].value == NULL) {
            free_properties(items, index);
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
        for (previous = 0U; previous < index; ++previous) {
            if (strcmp(input[previous].key, input[index].key) == 0) {
                free_properties(items, index);
                return COMTRACE_ANALYSIS_DUPLICATE_ID;
            }
        }
        items[index].key = copy_string(input[index].key);
        items[index].value = copy_string(input[index].value);
        if (items[index].key == NULL || items[index].value == NULL) {
            free_properties(items, index + 1U);
            return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
        }
    }
    *output = items;
    return COMTRACE_ANALYSIS_SUCCESS;
}


static COMTRACE_ANALYSIS_STATUS validate_properties(
    const COMTRACE_ANALYSIS_PROPERTY *properties,
    size_t count)
{
    size_t index;
    if (count != 0U && properties == NULL) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    for (index = 0U; index < count; ++index) {
        size_t previous;
        if (!has_text(properties[index].key) || properties[index].value == NULL) {
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
        for (previous = 0U; previous < index; ++previous) {
            if (strcmp(properties[previous].key, properties[index].key) == 0) {
                return COMTRACE_ANALYSIS_DUPLICATE_ID;
            }
        }
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}

static void free_strings(char **items, size_t count)
{
    size_t index;

    for (index = 0U; index < count; ++index) {
        free(items[index]);
    }
    free(items);
}

void comtrace_analysis_document_init(COMTRACE_ANALYSIS_DOCUMENT *document)
{
    if (document != NULL) {
        memset(document, 0, sizeof(*document));
    }
}

void comtrace_analysis_document_destroy(COMTRACE_ANALYSIS_DOCUMENT *document)
{
    size_t index;

    if (document == NULL) {
        return;
    }

    free(document->document_id);
    free(document->created_at_clock_domain);
    free(document->extensions_json);

    for (index = 0U; index < document->source_count; ++index) {
        free(document->sources[index].source_id);
        free(document->sources[index].kind);
        free(document->sources[index].locator);
        free(document->sources[index].content_hash_algorithm);
        free(document->sources[index].content_hash_value);
        free(document->sources[index].architecture);
        free_properties(document->sources[index].metadata, document->sources[index].metadata_count);
    }
    free(document->sources);

    for (index = 0U; index < document->entity_count; ++index) {
        free(document->entities[index].entity_id);
        free(document->entities[index].type);
        free_strings(document->entities[index].evidence_ids,
            document->entities[index].evidence_count);
        free_properties(document->entities[index].identity, document->entities[index].identity_count);
        free_properties(document->entities[index].attributes, document->entities[index].attribute_count);
    }
    free(document->entities);

    for (index = 0U; index < document->evidence_count; ++index) {
        size_t reference_index;
        free(document->evidence[index].evidence_id);
        free(document->evidence[index].kind);
        free(document->evidence[index].observed_value);
        free(document->evidence[index].decoder_name);
        free(document->evidence[index].decoder_version);
        free(document->evidence[index].notes);
        for (reference_index = 0U;
            reference_index < document->evidence[index].source_reference_count;
            ++reference_index) {
            free(document->evidence[index].source_references[reference_index].source_id);
            free(document->evidence[index].source_references[reference_index].provider_id);
            free(document->evidence[index].source_references[reference_index].field_path);
            free(document->evidence[index].source_references[reference_index].timestamp_clock_domain);
            free(document->evidence[index].source_references[reference_index].raw_value);
        }
        free(document->evidence[index].source_references);
    }
    free(document->evidence);

    for (index = 0U; index < document->relationship_count; ++index) {
        COMTRACE_ANALYSIS_RELATIONSHIP *relationship = &document->relationships[index];
        free(relationship->relationship_id);
        free(relationship->source_entity_id);
        free(relationship->target_entity_id);
        free(relationship->type);
        free(relationship->state);
        free(relationship->confidence);
        free_strings(relationship->evidence_ids, relationship->evidence_count);
        free_properties(relationship->attributes, relationship->attribute_count);
    }
    free(document->relationships);
    memset(document, 0, sizeof(*document));
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_source(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_SOURCE_INPUT *source
)
{
    COMTRACE_ANALYSIS_SOURCE item;

    if (document == NULL || source == NULL || !has_text(source->source_id) ||
        !has_text(source->kind)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    memset(&item, 0, sizeof(item));
    item.source_id = copy_string(source->source_id);
    item.kind = copy_string(source->kind);
    item.locator = copy_string(source->locator);
    if (item.source_id == NULL || item.kind == NULL ||
        (source->locator != NULL && item.locator == NULL)) {
        free(item.source_id);
        free(item.kind);
        free(item.locator);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }

    if (!reserve_items((void **)&document->sources, &document->source_capacity,
        document->source_count, sizeof(*document->sources))) {
        free(item.source_id);
        free(item.kind);
        free(item.locator);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }

    document->sources[document->source_count++] = item;
    return COMTRACE_ANALYSIS_SUCCESS;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_set_source_details(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *source_id,
    const COMTRACE_ANALYSIS_SOURCE_DETAILS *details
)
{
    size_t index;
    char *algorithm = NULL;
    char *hash_value = NULL;
    char *architecture = NULL;
    static const char *const architectures[] = { "x86", "x64", "arm64", "unknown" };

    if (document == NULL || !has_text(source_id) || details == NULL ||
        ((details->content_hash_algorithm == NULL) !=
         (details->content_hash_value == NULL)) ||
        (details->content_hash_algorithm != NULL &&
         (!has_text(details->content_hash_algorithm) || !has_text(details->content_hash_value))) ||
        (details->architecture != NULL &&
         !is_one_of(details->architecture, architectures,
             sizeof(architectures) / sizeof(architectures[0]))) ||
        (details->metadata_count > 0U && details->metadata == NULL)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    for (index = 0U; index < document->source_count; ++index) {
        if (strcmp(document->sources[index].source_id, source_id) == 0) break;
    }
    if (index == document->source_count) return COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
    if (document->sources[index].content_hash_algorithm != NULL ||
        document->sources[index].content_hash_value != NULL ||
        document->sources[index].architecture != NULL ||
        document->sources[index].metadata_count != 0U) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    if (details->content_hash_algorithm != NULL) {
        algorithm = copy_string(details->content_hash_algorithm);
        hash_value = copy_string(details->content_hash_value);
        if (algorithm == NULL || hash_value == NULL) {
            free(algorithm);
            free(hash_value);
            return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
        }
    }
    if (details->architecture != NULL) {
        architecture = copy_string(details->architecture);
        if (architecture == NULL) {
            free(algorithm);
            free(hash_value);
            return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
        }
    }
    {
        COMTRACE_ANALYSIS_PROPERTY *metadata = NULL;
        COMTRACE_ANALYSIS_STATUS property_status = copy_properties(
            details->metadata, details->metadata_count, &metadata);
        if (property_status != COMTRACE_ANALYSIS_SUCCESS) {
            free(algorithm);
            free(hash_value);
            free(architecture);
            return property_status;
        }
        document->sources[index].content_hash_algorithm = algorithm;
        document->sources[index].content_hash_value = hash_value;
        document->sources[index].architecture = architecture;
        document->sources[index].metadata = metadata;
        document->sources[index].metadata_count = details->metadata_count;
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_entity_full(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_ENTITY_INPUT *entity,
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *identity,
    size_t identity_count,
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *attributes,
    size_t attribute_count
)
{
    COMTRACE_ANALYSIS_ENTITY item;
    size_t index;

    if (document == NULL || entity == NULL || !has_text(entity->entity_id) ||
        !has_text(entity->type) ||
        (entity->evidence_count > 0U && entity->evidence_ids == NULL)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    memset(&item, 0, sizeof(item));
    {
        COMTRACE_ANALYSIS_STATUS property_status = copy_properties(
            identity, identity_count, &item.identity);
        if (property_status != COMTRACE_ANALYSIS_SUCCESS) return property_status;
        item.identity_count = identity_count;
        property_status = copy_properties(attributes, attribute_count, &item.attributes);
        if (property_status != COMTRACE_ANALYSIS_SUCCESS) {
            free_properties(item.identity, item.identity_count);
            return property_status;
        }
        item.attribute_count = attribute_count;
    }
    item.entity_id = copy_string(entity->entity_id);
    item.type = copy_string(entity->type);
    if (item.entity_id == NULL || item.type == NULL) {
        free(item.entity_id);
        free(item.type);
        free_properties(item.identity, item.identity_count);
        free_properties(item.attributes, item.attribute_count);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }

    if (entity->evidence_count > 0U) {
        if (entity->evidence_count > SIZE_MAX / sizeof(*item.evidence_ids)) {
            free(item.entity_id);
            free(item.type);
            free_properties(item.identity, item.identity_count);
            free_properties(item.attributes, item.attribute_count);
            return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
        }
        item.evidence_ids = (char **)calloc(entity->evidence_count, sizeof(*item.evidence_ids));
        if (item.evidence_ids == NULL) {
            free(item.entity_id);
            free(item.type);
            free_properties(item.identity, item.identity_count);
            free_properties(item.attributes, item.attribute_count);
            return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
        }
        for (index = 0U; index < entity->evidence_count; ++index) {
            if (!has_text(entity->evidence_ids[index])) {
                free(item.entity_id);
                free(item.type);
                free_strings(item.evidence_ids, index);
                free_properties(item.identity, item.identity_count);
                free_properties(item.attributes, item.attribute_count);
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            }
            item.evidence_ids[index] = copy_string(entity->evidence_ids[index]);
            if (item.evidence_ids[index] == NULL) {
                free(item.entity_id);
                free(item.type);
                free_strings(item.evidence_ids, index);
                free_properties(item.identity, item.identity_count);
                free_properties(item.attributes, item.attribute_count);
                return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
            }
        }
        item.evidence_count = entity->evidence_count;
    }

    if (!reserve_items((void **)&document->entities, &document->entity_capacity,
        document->entity_count, sizeof(*document->entities))) {
        free(item.entity_id);
        free(item.type);
        free_strings(item.evidence_ids, item.evidence_count);
        free_properties(item.identity, item.identity_count);
        free_properties(item.attributes, item.attribute_count);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }

    document->entities[document->entity_count++] = item;
    return COMTRACE_ANALYSIS_SUCCESS;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_entity(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_ENTITY_INPUT *entity
)
{
    return comtrace_analysis_document_add_entity_full(document, entity, NULL, 0U, NULL, 0U);
}

static int valid_guid(const char *value)
{
    size_t index;
    if (!has_text(value) || strlen(value) != 36U) return 0;
    for (index = 0U; index < 36U; ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') return 0;
        } else if (!((value[index] >= '0' && value[index] <= '9') ||
            (value[index] >= 'a' && value[index] <= 'f') ||
            (value[index] >= 'A' && value[index] <= 'F'))) {
            return 0;
        }
    }
    return 1;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_evidence_full(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_EVIDENCE_INPUT *evidence,
    const COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT *reference_details,
    const COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT *evidence_details
)
{
    COMTRACE_ANALYSIS_EVIDENCE item;
    size_t index;

    if (document == NULL || evidence == NULL || !has_text(evidence->evidence_id) ||
        !has_text(evidence->kind) || evidence->source_reference_count == 0U ||
        evidence->source_references == NULL ||
        evidence->source_reference_count > SIZE_MAX / sizeof(*item.source_references)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    memset(&item, 0, sizeof(item));
    if (evidence_details != NULL &&
        ((evidence_details->decoder_name == NULL) != (evidence_details->decoder_version == NULL) ||
         (evidence_details->decoder_name != NULL &&
          (!has_text(evidence_details->decoder_name) || !has_text(evidence_details->decoder_version))))) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    item.evidence_id = copy_string(evidence->evidence_id);
    item.kind = copy_string(evidence->kind);
    if (evidence_details != NULL) {
        item.observed_value = copy_string(evidence_details->observed_value);
        item.decoder_name = copy_string(evidence_details->decoder_name);
        item.decoder_version = copy_string(evidence_details->decoder_version);
        item.notes = copy_string(evidence_details->notes);
    }
    item.source_references = (COMTRACE_ANALYSIS_SOURCE_REFERENCE *)calloc(
        evidence->source_reference_count, sizeof(*item.source_references));
    if (item.evidence_id == NULL || item.kind == NULL || item.source_references == NULL ||
        (evidence_details != NULL &&
         ((evidence_details->observed_value != NULL && item.observed_value == NULL) ||
          (evidence_details->decoder_name != NULL && item.decoder_name == NULL) ||
          (evidence_details->decoder_version != NULL && item.decoder_version == NULL) ||
          (evidence_details->notes != NULL && item.notes == NULL)))) {
        free(item.evidence_id);
        free(item.kind);
        free(item.observed_value);
        free(item.decoder_name);
        free(item.decoder_version);
        free(item.notes);
        free(item.source_references);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }

    for (index = 0U; index < evidence->source_reference_count; ++index) {
        if (!has_text(evidence->source_references[index].source_id)) {
            size_t cleanup_index;
            for (cleanup_index = 0U; cleanup_index < index; ++cleanup_index) {
                free(item.source_references[cleanup_index].source_id);
                free(item.source_references[cleanup_index].provider_id);
                free(item.source_references[cleanup_index].field_path);
                    free(item.source_references[cleanup_index].timestamp_clock_domain);
                    free(item.source_references[cleanup_index].raw_value);
            }
            free(item.source_references);
            free(item.evidence_id);
            free(item.kind);
            free(item.observed_value);
            free(item.decoder_name);
            free(item.decoder_version);
            free(item.notes);
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
        item.source_references[index].source_id =
            copy_string(evidence->source_references[index].source_id);
        if (item.source_references[index].source_id == NULL) {
            size_t cleanup_index;
            for (cleanup_index = 0U; cleanup_index <= index; ++cleanup_index) {
                free(item.source_references[cleanup_index].source_id);
                free(item.source_references[cleanup_index].provider_id);
                free(item.source_references[cleanup_index].field_path);
                    free(item.source_references[cleanup_index].timestamp_clock_domain);
                    free(item.source_references[cleanup_index].raw_value);
            }
            free(item.source_references);
            free(item.evidence_id);
            free(item.kind);
            free(item.observed_value);
            free(item.decoder_name);
            free(item.decoder_version);
            free(item.notes);
            return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
        }
        if (reference_details != NULL) {
            const COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT *details = &reference_details[index];
            COMTRACE_ANALYSIS_SOURCE_REFERENCE *reference = &item.source_references[index];
            if ((details->provider_id != NULL && !valid_guid(details->provider_id)) ||
                (details->has_event_version && details->event_version > 255U) ||
                (details->field_path != NULL && !has_text(details->field_path)) ||
                (details->has_timestamp &&
                 (details->timestamp_clock_domain == NULL ||
                  !is_one_of(details->timestamp_clock_domain,
                      (const char *const[]) { "etw_qpc", "system_time", "etw_cpu_cycle", "file_time", "unknown" }, 5U) ||
                  (details->has_timestamp_frequency && details->timestamp_frequency <= 0))) ||
                (!details->has_timestamp && details->has_timestamp_frequency)) {
                size_t cleanup_index;
                for (cleanup_index = 0U; cleanup_index <= index; ++cleanup_index) {
                    free(item.source_references[cleanup_index].source_id);
                    free(item.source_references[cleanup_index].provider_id);
                    free(item.source_references[cleanup_index].field_path);
                    free(item.source_references[cleanup_index].timestamp_clock_domain);
                    free(item.source_references[cleanup_index].raw_value);
                }
                free(item.source_references);
                free(item.evidence_id);
                free(item.kind);
                free(item.observed_value);
                free(item.decoder_name);
                free(item.decoder_version);
                free(item.notes);
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            }
            reference->has_record_index = details->has_record_index != 0;
            reference->record_index = details->record_index;
            reference->has_byte_offset = details->has_byte_offset != 0;
            reference->byte_offset = details->byte_offset;
            reference->has_byte_length = details->has_byte_length != 0;
            reference->byte_length = details->byte_length;
            reference->has_event_id = details->has_event_id != 0;
            reference->event_id = details->event_id;
            reference->has_event_version = details->has_event_version != 0;
            reference->event_version = details->event_version;
            reference->provider_id = copy_string(details->provider_id);
            reference->field_path = copy_string(details->field_path);
            reference->timestamp_clock_domain = details->has_timestamp ?
                copy_string(details->timestamp_clock_domain) : NULL;
            reference->has_timestamp = details->has_timestamp != 0;
            reference->timestamp_value = details->timestamp_value;
            reference->has_timestamp_frequency = details->has_timestamp_frequency != 0;
            reference->timestamp_frequency = details->timestamp_frequency;
            reference->raw_value = copy_string(details->raw_value);
            if ((details->provider_id != NULL && reference->provider_id == NULL) ||
                (details->field_path != NULL && reference->field_path == NULL) ||
                (details->has_timestamp && reference->timestamp_clock_domain == NULL) ||
                (details->raw_value != NULL && reference->raw_value == NULL)) {
                size_t cleanup_index;
                for (cleanup_index = 0U; cleanup_index <= index; ++cleanup_index) {
                    free(item.source_references[cleanup_index].source_id);
                    free(item.source_references[cleanup_index].provider_id);
                    free(item.source_references[cleanup_index].field_path);
                    free(item.source_references[cleanup_index].timestamp_clock_domain);
                    free(item.source_references[cleanup_index].raw_value);
                }
                free(item.source_references);
                free(item.evidence_id);
                free(item.kind);
                free(item.observed_value);
                free(item.decoder_name);
                free(item.decoder_version);
                free(item.notes);
                return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
            }
        }
    }
    item.source_reference_count = evidence->source_reference_count;

    if (!reserve_items((void **)&document->evidence, &document->evidence_capacity,
        document->evidence_count, sizeof(*document->evidence))) {
        for (index = 0U; index < item.source_reference_count; ++index) {
            free(item.source_references[index].source_id);
            free(item.source_references[index].provider_id);
            free(item.source_references[index].field_path);
            free(item.source_references[index].timestamp_clock_domain);
            free(item.source_references[index].raw_value);
        }
        free(item.source_references);
        free(item.evidence_id);
        free(item.kind);
        free(item.observed_value);
        free(item.decoder_name);
        free(item.decoder_version);
        free(item.notes);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }

    document->evidence[document->evidence_count++] = item;
    return COMTRACE_ANALYSIS_SUCCESS;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_evidence_ex(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_EVIDENCE_INPUT *evidence,
    const COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT *reference_details
)
{
    return comtrace_analysis_document_add_evidence_full(
        document, evidence, reference_details, NULL);
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_evidence(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_EVIDENCE_INPUT *evidence
)
{
    return comtrace_analysis_document_add_evidence_ex(document, evidence, NULL);
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_relationship(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_RELATIONSHIP_INPUT *relationship
)
{
    COMTRACE_ANALYSIS_RELATIONSHIP item;
    size_t index;

    if (document == NULL || relationship == NULL ||
        !has_text(relationship->relationship_id) ||
        !has_text(relationship->source_entity_id) ||
        !has_text(relationship->target_entity_id) ||
        !has_text(relationship->type) || !has_text(relationship->state) ||
        !has_text(relationship->confidence) || relationship->evidence_count == 0U ||
        relationship->evidence_ids == NULL) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    memset(&item, 0, sizeof(item));
    {
        COMTRACE_ANALYSIS_STATUS property_status = copy_properties(
            relationship->attributes, relationship->attribute_count, &item.attributes);
        if (property_status != COMTRACE_ANALYSIS_SUCCESS) return property_status;
        item.attribute_count = relationship->attribute_count;
    }
    item.relationship_id = copy_string(relationship->relationship_id);
    item.source_entity_id = copy_string(relationship->source_entity_id);
    item.target_entity_id = copy_string(relationship->target_entity_id);
    item.type = copy_string(relationship->type);
    item.state = copy_string(relationship->state);
    item.confidence = copy_string(relationship->confidence);
    if (item.relationship_id == NULL || item.source_entity_id == NULL ||
        item.target_entity_id == NULL || item.type == NULL ||
        item.state == NULL || item.confidence == NULL) {
        free(item.relationship_id);
        free(item.source_entity_id);
        free(item.target_entity_id);
        free(item.type);
        free(item.state);
        free(item.confidence);
        free_properties(item.attributes, item.attribute_count);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }

    if (relationship->evidence_count > SIZE_MAX / sizeof(*item.evidence_ids)) {
        free(item.relationship_id);
        free(item.source_entity_id);
        free(item.target_entity_id);
        free(item.type);
        free(item.state);
        free(item.confidence);
        free_properties(item.attributes, item.attribute_count);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }

    item.evidence_ids = (char **)calloc(relationship->evidence_count, sizeof(*item.evidence_ids));
    if (item.evidence_ids == NULL) {
        free(item.relationship_id);
        free(item.source_entity_id);
        free(item.target_entity_id);
        free(item.type);
        free(item.state);
        free(item.confidence);
        free_properties(item.attributes, item.attribute_count);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }
    for (index = 0U; index < relationship->evidence_count; ++index) {
        if (!has_text(relationship->evidence_ids[index])) {
            free(item.relationship_id);
            free(item.source_entity_id);
            free(item.target_entity_id);
            free(item.type);
            free(item.state);
            free(item.confidence);
            free_strings(item.evidence_ids, index);
            free_properties(item.attributes, item.attribute_count);
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
        item.evidence_ids[index] = copy_string(relationship->evidence_ids[index]);
        if (item.evidence_ids[index] == NULL) {
            free(item.relationship_id);
            free(item.source_entity_id);
            free(item.target_entity_id);
            free(item.type);
            free(item.state);
            free(item.confidence);
            free_strings(item.evidence_ids, index);
            free_properties(item.attributes, item.attribute_count);
            return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
        }
    }
    item.evidence_count = relationship->evidence_count;

    if (!reserve_items((void **)&document->relationships, &document->relationship_capacity,
        document->relationship_count, sizeof(*document->relationships))) {
        free(item.relationship_id);
        free(item.source_entity_id);
        free(item.target_entity_id);
        free(item.type);
        free(item.state);
        free(item.confidence);
        free_strings(item.evidence_ids, item.evidence_count);
        free_properties(item.attributes, item.attribute_count);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }

    document->relationships[document->relationship_count++] = item;
    return COMTRACE_ANALYSIS_SUCCESS;
}


static int compare_string_pointers(const void *left, const void *right)
{
    const char *left_value = *(const char *const *)left;
    const char *right_value = *(const char *const *)right;
    return strcmp(left_value, right_value);
}

static int sorted_string_contains(
    const char *const *values,
    size_t count,
    const char *value
)
{
    size_t low = 0U;
    size_t high = count;

    while (low < high) {
        size_t middle = low + (high - low) / 2U;
        int comparison = strcmp(values[middle], value);
        if (comparison == 0) return 1;
        if (comparison < 0) low = middle + 1U;
        else high = middle;
    }
    return 0;
}

static int sorted_strings_have_duplicates(const char *const *values, size_t count)
{
    size_t index;
    for (index = 1U; index < count; ++index) {
        if (strcmp(values[index - 1U], values[index]) == 0) return 1;
    }
    return 0;
}


COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_validate(
    const COMTRACE_ANALYSIS_DOCUMENT *document
)
{
    const char **source_ids = NULL;
    const char **entity_ids = NULL;
    const char **evidence_ids = NULL;
    const char **relationship_ids = NULL;
    size_t index;
    size_t evidence_index;
    size_t reference_index;
    COMTRACE_ANALYSIS_STATUS status = COMTRACE_ANALYSIS_SUCCESS;

    if (document == NULL ||
        (document->source_count != 0U && document->sources == NULL) ||
        (document->entity_count != 0U && document->entities == NULL) ||
        (document->evidence_count != 0U && document->evidence == NULL) ||
        (document->relationship_count != 0U && document->relationships == NULL)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    if (document->extensions_json != NULL &&
        !comtrace_analysis_json_validate_object(document->extensions_json)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    if (document->has_metadata &&
        (!has_text(document->document_id) ||
         !has_text(document->created_at_clock_domain) ||
         !is_one_of(document->created_at_clock_domain,
             (const char *const[]) { "etw_qpc", "system_time", "etw_cpu_cycle", "file_time", "unknown" }, 5U) ||
         (document->has_created_at_frequency && document->created_at_frequency <= 0LL))) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    if (!document->has_created_at_frequency && document->created_at_frequency != 0LL) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    if (document->source_count > SIZE_MAX / sizeof(*source_ids) ||
        document->entity_count > SIZE_MAX / sizeof(*entity_ids) ||
        document->evidence_count > SIZE_MAX / sizeof(*evidence_ids) ||
        document->relationship_count > SIZE_MAX / sizeof(*relationship_ids)) {
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }
    if (document->source_count != 0U) source_ids = (const char **)malloc(document->source_count * sizeof(*source_ids));
    if (document->entity_count != 0U) entity_ids = (const char **)malloc(document->entity_count * sizeof(*entity_ids));
    if (document->evidence_count != 0U) evidence_ids = (const char **)malloc(document->evidence_count * sizeof(*evidence_ids));
    if (document->relationship_count != 0U) relationship_ids = (const char **)malloc(document->relationship_count * sizeof(*relationship_ids));
    if ((document->source_count != 0U && source_ids == NULL) ||
        (document->entity_count != 0U && entity_ids == NULL) ||
        (document->evidence_count != 0U && evidence_ids == NULL) ||
        (document->relationship_count != 0U && relationship_ids == NULL)) {
        status = COMTRACE_ANALYSIS_ALLOCATION_FAILED;
        goto cleanup;
    }

    for (index = 0U; index < document->source_count; ++index) {
        source_ids[index] = document->sources[index].source_id;
        if (!has_text(source_ids[index])) {
            status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            goto cleanup;
        }
    }
    for (index = 0U; index < document->entity_count; ++index) {
        entity_ids[index] = document->entities[index].entity_id;
        if (!has_text(entity_ids[index])) {
            status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            goto cleanup;
        }
    }
    for (index = 0U; index < document->evidence_count; ++index) {
        evidence_ids[index] = document->evidence[index].evidence_id;
        if (!has_text(evidence_ids[index])) {
            status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            goto cleanup;
        }
    }
    for (index = 0U; index < document->relationship_count; ++index) {
        relationship_ids[index] = document->relationships[index].relationship_id;
        if (!has_text(relationship_ids[index])) {
            status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            goto cleanup;
        }
    }

    if (document->source_count > 1U)
        qsort(source_ids, document->source_count, sizeof(*source_ids), compare_string_pointers);
    if (document->entity_count > 1U)
        qsort(entity_ids, document->entity_count, sizeof(*entity_ids), compare_string_pointers);
    if (document->evidence_count > 1U)
        qsort(evidence_ids, document->evidence_count, sizeof(*evidence_ids), compare_string_pointers);
    if (document->relationship_count > 1U)
        qsort(relationship_ids, document->relationship_count, sizeof(*relationship_ids), compare_string_pointers);

    if (sorted_strings_have_duplicates(source_ids, document->source_count) ||
        sorted_strings_have_duplicates(entity_ids, document->entity_count) ||
        sorted_strings_have_duplicates(evidence_ids, document->evidence_count) ||
        sorted_strings_have_duplicates(relationship_ids, document->relationship_count)) {
        status = COMTRACE_ANALYSIS_DUPLICATE_ID;
        goto cleanup;
    }

    for (index = 0U; index < document->source_count; ++index) {
        static const char *const architectures[] = { "x86", "x64", "arm64", "unknown" };
        const COMTRACE_ANALYSIS_SOURCE *source = &document->sources[index];
        if (!valid_source_kind(source->kind) ||
            ((source->content_hash_algorithm == NULL) != (source->content_hash_value == NULL)) ||
            (source->content_hash_algorithm != NULL &&
             (!has_text(source->content_hash_algorithm) || !has_text(source->content_hash_value))) ||
            (source->architecture != NULL &&
             !is_one_of(source->architecture, architectures, sizeof(architectures) / sizeof(architectures[0]))) ||
            !has_text(source->kind)) {
            status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            goto cleanup;
        }
        status = validate_properties(source->metadata, source->metadata_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) goto cleanup;
    }

    for (index = 0U; index < document->entity_count; ++index) {
        const COMTRACE_ANALYSIS_ENTITY *entity = &document->entities[index];
        if (!valid_entity_type(entity->type) ||
            (entity->evidence_count != 0U && entity->evidence_ids == NULL)) {
            status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            goto cleanup;
        }
        status = validate_properties(entity->identity, entity->identity_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) goto cleanup;
        status = validate_properties(entity->attributes, entity->attribute_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) goto cleanup;
        for (evidence_index = 0U; evidence_index < entity->evidence_count; ++evidence_index) {
            if (!has_text(entity->evidence_ids[evidence_index])) {
                status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                goto cleanup;
            }
            if (contains_id(entity->evidence_ids, evidence_index, entity->evidence_ids[evidence_index])) {
                status = COMTRACE_ANALYSIS_DUPLICATE_ID;
                goto cleanup;
            }
            if (!sorted_string_contains(evidence_ids, document->evidence_count, entity->evidence_ids[evidence_index])) {
                status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
                goto cleanup;
            }
        }
    }

    for (index = 0U; index < document->evidence_count; ++index) {
        const COMTRACE_ANALYSIS_EVIDENCE *evidence = &document->evidence[index];
        if (!valid_evidence_kind(evidence->kind) ||
            evidence->source_reference_count == 0U || evidence->source_references == NULL ||
            ((evidence->decoder_name == NULL) != (evidence->decoder_version == NULL)) ||
            (evidence->decoder_name != NULL &&
             (!has_text(evidence->decoder_name) || !has_text(evidence->decoder_version)))) {
            status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            goto cleanup;
        }
        for (reference_index = 0U; reference_index < evidence->source_reference_count; ++reference_index) {
            const COMTRACE_ANALYSIS_SOURCE_REFERENCE *reference = &evidence->source_references[reference_index];
            if (!has_text(reference->source_id) ||
                (reference->provider_id != NULL && !valid_guid(reference->provider_id)) ||
                (reference->field_path != NULL && !has_text(reference->field_path)) ||
                (reference->has_event_version && reference->event_version > 255U) ||
                (reference->has_timestamp &&
                 (!has_text(reference->timestamp_clock_domain) ||
                  !is_one_of(reference->timestamp_clock_domain,
                      (const char *const[]) { "etw_qpc", "system_time", "etw_cpu_cycle", "file_time", "unknown" }, 5U) ||
                  (reference->has_timestamp_frequency && reference->timestamp_frequency <= 0LL))) ||
                (!reference->has_timestamp &&
                 (reference->has_timestamp_frequency || reference->timestamp_clock_domain != NULL ||
                  reference->timestamp_frequency != 0LL))) {
                status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                goto cleanup;
            }
            if (!sorted_string_contains(source_ids, document->source_count, reference->source_id)) {
                status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
                goto cleanup;
            }
        }
    }

    for (index = 0U; index < document->relationship_count; ++index) {
        const COMTRACE_ANALYSIS_RELATIONSHIP *relationship = &document->relationships[index];
        if (!has_text(relationship->source_entity_id) ||
            !has_text(relationship->target_entity_id) ||
            !valid_relationship_type(relationship->type) ||
            !valid_relationship_state(relationship->state) ||
            !valid_confidence(relationship->confidence) ||
            relationship->evidence_count == 0U || relationship->evidence_ids == NULL) {
            status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            goto cleanup;
        }
        status = validate_properties(relationship->attributes, relationship->attribute_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) goto cleanup;
        if (!sorted_string_contains(entity_ids, document->entity_count, relationship->source_entity_id) ||
            !sorted_string_contains(entity_ids, document->entity_count, relationship->target_entity_id)) {
            status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
            goto cleanup;
        }
        for (evidence_index = 0U; evidence_index < relationship->evidence_count; ++evidence_index) {
            if (!has_text(relationship->evidence_ids[evidence_index])) {
                status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                goto cleanup;
            }
            if (contains_id(relationship->evidence_ids, evidence_index,
                relationship->evidence_ids[evidence_index])) {
                status = COMTRACE_ANALYSIS_DUPLICATE_ID;
                goto cleanup;
            }
            if (!sorted_string_contains(evidence_ids, document->evidence_count, relationship->evidence_ids[evidence_index])) {
                status = COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
                goto cleanup;
            }
        }
    }

cleanup:
    free(source_ids);
    free(entity_ids);
    free(evidence_ids);
    free(relationship_ids);
    return status;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_set_metadata(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *document_id,
    long long created_at_value,
    const char *clock_domain
)
{
    return comtrace_analysis_document_set_metadata_ex(
        document, document_id, created_at_value, clock_domain, 0LL);
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_set_metadata_ex(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *document_id,
    long long created_at_value,
    const char *clock_domain,
    long long created_at_frequency
)
{
    char *id_copy;
    char *clock_copy;

    if (document == NULL || document->has_metadata || document_id == NULL ||
        document_id[0] == '\0' || clock_domain == NULL ||
        created_at_frequency < 0LL ||
        (strcmp(clock_domain, "etw_qpc") != 0 &&
         strcmp(clock_domain, "system_time") != 0 &&
         strcmp(clock_domain, "etw_cpu_cycle") != 0 &&
         strcmp(clock_domain, "file_time") != 0 &&
         strcmp(clock_domain, "unknown") != 0)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    id_copy = copy_string(document_id);
    clock_copy = copy_string(clock_domain);
    if (id_copy == NULL || clock_copy == NULL) {
        free(id_copy);
        free(clock_copy);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }
    document->document_id = id_copy;
    document->created_at_clock_domain = clock_copy;
    document->created_at_value = created_at_value;
    document->created_at_frequency = created_at_frequency;
    document->has_created_at_frequency = created_at_frequency > 0LL;
    document->has_metadata = 1;
    return COMTRACE_ANALYSIS_SUCCESS;
}
