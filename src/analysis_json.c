#include "comtrace_analysis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *data;
    size_t length;
    size_t capacity;
} JSON_BUFFER;

static int reserve(JSON_BUFFER *buffer, size_t extra)
{
    size_t needed;
    size_t capacity;
    char *next;

    if (extra > (size_t)-1 - buffer->length - 1U) return 0;
    needed = buffer->length + extra + 1U;
    if (needed <= buffer->capacity) return 1;
    capacity = buffer->capacity == 0U ? 256U : buffer->capacity;
    while (capacity < needed) {
        if (capacity > (size_t)-1 / 2U) { capacity = needed; break; }
        capacity *= 2U;
    }
    next = (char *)realloc(buffer->data, capacity);
    if (next == NULL) return 0;
    buffer->data = next;
    buffer->capacity = capacity;
    return 1;
}

static int append_n(JSON_BUFFER *buffer, const char *value, size_t length)
{
    if (!reserve(buffer, length)) return 0;
    memcpy(buffer->data + buffer->length, value, length);
    buffer->length += length;
    buffer->data[buffer->length] = '\0';
    return 1;
}

static int append_text(JSON_BUFFER *buffer, const char *value)
{
    return append_n(buffer, value, strlen(value));
}

static int append_string(JSON_BUFFER *buffer, const char *value)
{
    const unsigned char *cursor = (const unsigned char *)value;
    if (!append_text(buffer, "\"")) return 0;
    while (*cursor != 0U) {
        char escaped[7];
        switch (*cursor) {
        case '"': if (!append_text(buffer, "\\\"")) return 0; break;
        case '\\': if (!append_text(buffer, "\\\\")) return 0; break;
        case '\b': if (!append_text(buffer, "\\b")) return 0; break;
        case '\f': if (!append_text(buffer, "\\f")) return 0; break;
        case '\n': if (!append_text(buffer, "\\n")) return 0; break;
        case '\r': if (!append_text(buffer, "\\r")) return 0; break;
        case '\t': if (!append_text(buffer, "\\t")) return 0; break;
        default:
            if (*cursor < 0x20U) {
                (void)snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned int)*cursor);
                if (!append_text(buffer, escaped)) return 0;
            } else if (!append_n(buffer, (const char *)cursor, 1U)) return 0;
        }
        ++cursor;
    }
    return append_text(buffer, "\"");
}

static int append_ids(JSON_BUFFER *buffer, char *const *ids, size_t count)
{
    size_t index;
    if (!append_text(buffer, "[")) return 0;
    for (index = 0U; index < count; ++index) {
        if (index != 0U && !append_text(buffer, ",")) return 0;
        if (!append_string(buffer, ids[index])) return 0;
    }
    return append_text(buffer, "]");
}

static int append_properties(JSON_BUFFER *buffer,
    const COMTRACE_ANALYSIS_PROPERTY *properties, size_t count);

static int append_source(JSON_BUFFER *buffer, const COMTRACE_ANALYSIS_SOURCE *source)
{
    if (!append_text(buffer, "{\"source_id\":") ||
        !append_string(buffer, source->source_id) ||
        !append_text(buffer, ",\"kind\":") ||
        !append_string(buffer, source->kind)) return 0;
    if (source->locator != NULL &&
        (!append_text(buffer, ",\"locator\":") || !append_string(buffer, source->locator))) return 0;
    if (source->content_hash_algorithm != NULL &&
        (!append_text(buffer, ",\"content_hash\":{\"algorithm\":") ||
         !append_string(buffer, source->content_hash_algorithm) ||
         !append_text(buffer, ",\"value\":") ||
         !append_string(buffer, source->content_hash_value) ||
         !append_text(buffer, "}"))) return 0;
    if (source->architecture != NULL &&
        (!append_text(buffer, ",\"architecture\":") ||
         !append_string(buffer, source->architecture))) return 0;
    if (source->metadata_count != 0U &&
        (!append_text(buffer, ",\"metadata\":") ||
         !append_properties(buffer, source->metadata, source->metadata_count))) return 0;
    return append_text(buffer, "}");
}

static int append_properties(JSON_BUFFER *buffer,
    const COMTRACE_ANALYSIS_PROPERTY *properties, size_t count)
{
    size_t index;
    if (!append_text(buffer, "{")) return 0;
    for (index = 0U; index < count; ++index) {
        if (index != 0U && !append_text(buffer, ",")) return 0;
        if (!append_string(buffer, properties[index].key) ||
            !append_text(buffer, ":") ||
            !append_string(buffer, properties[index].value)) return 0;
    }
    return append_text(buffer, "}");
}

static int append_entity(JSON_BUFFER *buffer, const COMTRACE_ANALYSIS_ENTITY *entity)
{
    if (!append_text(buffer, "{\"entity_id\":") ||
        !append_string(buffer, entity->entity_id) ||
        !append_text(buffer, ",\"type\":") ||
        !append_string(buffer, entity->type)) return 0;
    if (entity->identity_count != 0U &&
        (!append_text(buffer, ",\"identity\":") ||
         !append_properties(buffer, entity->identity, entity->identity_count))) return 0;
    if (entity->attribute_count != 0U &&
        (!append_text(buffer, ",\"attributes\":") ||
         !append_properties(buffer, entity->attributes, entity->attribute_count))) return 0;
    if (entity->evidence_count != 0U &&
        (!append_text(buffer, ",\"evidence_ids\":") ||
         !append_ids(buffer, entity->evidence_ids, entity->evidence_count))) return 0;
    return append_text(buffer, "}");
}

static int append_unsigned(JSON_BUFFER *buffer, unsigned long long value)
{
    char number[32];
    int count = snprintf(number, sizeof(number), "%llu", value);
    return count >= 0 && (size_t)count < sizeof(number) &&
        append_n(buffer, number, (size_t)count);
}

static int append_source_reference(JSON_BUFFER *buffer,
    const COMTRACE_ANALYSIS_SOURCE_REFERENCE *reference)
{
    if (!append_text(buffer, "{\"source_id\":") ||
        !append_string(buffer, reference->source_id)) return 0;
    if (reference->has_record_index &&
        (!append_text(buffer, ",\"record_index\":") ||
         !append_unsigned(buffer, reference->record_index))) return 0;
    if (reference->has_byte_offset &&
        (!append_text(buffer, ",\"byte_offset\":") ||
         !append_unsigned(buffer, reference->byte_offset))) return 0;
    if (reference->has_byte_length &&
        (!append_text(buffer, ",\"byte_length\":") ||
         !append_unsigned(buffer, reference->byte_length))) return 0;
    if (reference->provider_id != NULL &&
        (!append_text(buffer, ",\"provider_id\":") ||
         !append_string(buffer, reference->provider_id))) return 0;
    if (reference->has_event_id &&
        (!append_text(buffer, ",\"event_id\":") ||
         !append_unsigned(buffer, reference->event_id))) return 0;
    if (reference->has_event_version &&
        (!append_text(buffer, ",\"event_version\":") ||
         !append_unsigned(buffer, reference->event_version))) return 0;
    if (reference->field_path != NULL &&
        (!append_text(buffer, ",\"field_path\":") ||
         !append_string(buffer, reference->field_path))) return 0;
    if (reference->has_timestamp) {
        char number[32];
        int count = snprintf(number, sizeof(number), "%lld", reference->timestamp_value);
        if (!append_text(buffer, ",\"timestamp\":{\"value\":") ||
            count < 0 || (size_t)count >= sizeof(number) ||
            !append_n(buffer, number, (size_t)count) ||
            !append_text(buffer, ",\"clock_domain\":") ||
            !append_string(buffer, reference->timestamp_clock_domain)) return 0;
        if (reference->has_timestamp_frequency) {
            count = snprintf(number, sizeof(number), "%lld", reference->timestamp_frequency);
            if (count < 0 || (size_t)count >= sizeof(number) ||
                !append_text(buffer, ",\"frequency\":") ||
                !append_n(buffer, number, (size_t)count)) return 0;
        }
        if (!append_text(buffer, "}")) return 0;
    }
    if (reference->raw_value != NULL &&
        (!append_text(buffer, ",\"raw_value\":") ||
         !append_string(buffer, reference->raw_value))) return 0;
    return append_text(buffer, "}");
}

static int append_evidence(JSON_BUFFER *buffer, const COMTRACE_ANALYSIS_EVIDENCE *evidence)
{
    size_t index;
    if (!append_text(buffer, "{\"evidence_id\":") ||
        !append_string(buffer, evidence->evidence_id) ||
        !append_text(buffer, ",\"kind\":") ||
        !append_string(buffer, evidence->kind) ||
        !append_text(buffer, ",\"source_references\":[")) return 0;
    for (index = 0U; index < evidence->source_reference_count; ++index) {
        if (index != 0U && !append_text(buffer, ",")) return 0;
        if (!append_source_reference(buffer, &evidence->source_references[index])) return 0;
    }
    if (!append_text(buffer, "]")) return 0;
    if (evidence->observed_value != NULL &&
        (!append_text(buffer, ",\"observed_value\":") ||
         !append_string(buffer, evidence->observed_value))) return 0;
    if (evidence->decoder_name != NULL &&
        (!append_text(buffer, ",\"decoder\":{\"name\":") ||
         !append_string(buffer, evidence->decoder_name) ||
         !append_text(buffer, ",\"version\":") ||
         !append_string(buffer, evidence->decoder_version) ||
         !append_text(buffer, "}"))) return 0;
    if (evidence->notes != NULL &&
        (!append_text(buffer, ",\"notes\":") ||
         !append_string(buffer, evidence->notes))) return 0;
    return append_text(buffer, "}");
}

static int append_relationship(JSON_BUFFER *buffer, const COMTRACE_ANALYSIS_RELATIONSHIP *item)
{
    if (!append_text(buffer, "{\"relationship_id\":") ||
        !append_string(buffer, item->relationship_id) ||
        !append_text(buffer, ",\"source_entity_id\":") ||
        !append_string(buffer, item->source_entity_id) ||
        !append_text(buffer, ",\"target_entity_id\":") ||
        !append_string(buffer, item->target_entity_id) ||
        !append_text(buffer, ",\"type\":") ||
        !append_string(buffer, item->type) ||
        !append_text(buffer, ",\"state\":") ||
        !append_string(buffer, item->state) ||
        !append_text(buffer, ",\"confidence\":") ||
        !append_string(buffer, item->confidence) ||
        !append_text(buffer, ",\"evidence_ids\":") ||
        !append_ids(buffer, item->evidence_ids, item->evidence_count)) return 0;
    if (item->attribute_count != 0U &&
        (!append_text(buffer, ",\"attributes\":") ||
         !append_properties(buffer, item->attributes, item->attribute_count))) return 0;
    return append_text(buffer, "}");
}

static int append_array_start(JSON_BUFFER *buffer, const char *name)
{
    return append_text(buffer, ",\"") && append_text(buffer, name) && append_text(buffer, "\":[");
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_to_json(
    const COMTRACE_ANALYSIS_DOCUMENT *document,
    char **json_out,
    size_t *length_out)
{
    JSON_BUFFER buffer = { 0 };
    size_t index;

    COMTRACE_ANALYSIS_STATUS validation_status;

    if (json_out != NULL) *json_out = NULL;
    if (length_out != NULL) *length_out = 0U;
    if (document == NULL || json_out == NULL || length_out == NULL ||
        !document->has_metadata || document->document_id == NULL ||
        document->created_at_clock_domain == NULL) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    validation_status = comtrace_analysis_document_validate(document);
    if (validation_status != COMTRACE_ANALYSIS_SUCCESS) return validation_status;
    if (!append_text(&buffer, "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,\"document_id\":") ||
        !append_string(&buffer, document->document_id) ||
        !append_text(&buffer, ",\"created_at\":{\"value\":")) goto allocation_failure;
    {
        char number[32];
        int count = snprintf(number, sizeof(number), "%lld", document->created_at_value);
        if (count < 0 || (size_t)count >= sizeof(number) || !append_n(&buffer, number, (size_t)count))
            goto allocation_failure;
    }
    if (!append_text(&buffer, ",\"clock_domain\":") ||
        !append_string(&buffer, document->created_at_clock_domain)) goto allocation_failure;
    if (document->has_created_at_frequency) {
        char frequency[32];
        int frequency_count = snprintf(frequency, sizeof(frequency), "%lld",
            document->created_at_frequency);
        if (frequency_count < 0 || (size_t)frequency_count >= sizeof(frequency) ||
            !append_text(&buffer, ",\"frequency\":") ||
            !append_n(&buffer, frequency, (size_t)frequency_count))
            goto allocation_failure;
    }
    if (!append_text(&buffer, "}")) goto allocation_failure;

    if (!append_array_start(&buffer, "sources")) goto allocation_failure;
    for (index = 0U; index < document->source_count; ++index) {
        if (index != 0U && !append_text(&buffer, ",")) goto allocation_failure;
        if (!append_source(&buffer, &document->sources[index])) goto allocation_failure;
    }
    if (!append_text(&buffer, "]") || !append_array_start(&buffer, "entities")) goto allocation_failure;
    for (index = 0U; index < document->entity_count; ++index) {
        if (index != 0U && !append_text(&buffer, ",")) goto allocation_failure;
        if (!append_entity(&buffer, &document->entities[index])) goto allocation_failure;
    }
    if (!append_text(&buffer, "]") || !append_array_start(&buffer, "relationships")) goto allocation_failure;
    for (index = 0U; index < document->relationship_count; ++index) {
        if (index != 0U && !append_text(&buffer, ",")) goto allocation_failure;
        if (!append_relationship(&buffer, &document->relationships[index])) goto allocation_failure;
    }
    if (!append_text(&buffer, "]") || !append_array_start(&buffer, "evidence")) goto allocation_failure;
    for (index = 0U; index < document->evidence_count; ++index) {
        if (index != 0U && !append_text(&buffer, ",")) goto allocation_failure;
        if (!append_evidence(&buffer, &document->evidence[index])) goto allocation_failure;
    }
    if (!append_text(&buffer, "]")) goto allocation_failure;
    if (document->extensions_json != NULL &&
        (!append_text(&buffer, ",\"extensions\":") ||
         !append_text(&buffer, document->extensions_json))) goto allocation_failure;
    if (!append_text(&buffer, "}")) goto allocation_failure;
    *json_out = buffer.data;
    *length_out = buffer.length;
    return COMTRACE_ANALYSIS_SUCCESS;

allocation_failure:
    free(buffer.data);
    return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
}

void comtrace_analysis_json_free(char *json)
{
    free(json);
}
