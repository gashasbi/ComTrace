#include "analysis_adapters.h"

#include <stdio.h>
#include <string.h>

static int format_unsigned(char *buffer, size_t capacity, unsigned long long value)
{
    int count = snprintf(buffer, capacity, "%llu", value);
    return count >= 0 && (size_t)count < capacity;
}

static int format_signed(char *buffer, size_t capacity, long long value)
{
    int count = snprintf(buffer, capacity, "%lld", value);
    return count >= 0 && (size_t)count < capacity;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_process_lifecycle(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *catalog,
    const char *source_id)
{
    size_t index;
    if (document == NULL || catalog == NULL || source_id == NULL || source_id[0] == '\0' ||
        (catalog->count != 0U && catalog->items == NULL)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    for (index = 0U; index < catalog->count; ++index) {
        const COMTRACE_PROCESS_LIFETIME *lifetime = &catalog->items[index];
        char entity_id[96];
        char evidence_id[112];
        char process_id[32];
        char generation[32];
        char parent_process_id[32];
        char first_seen[32];
        char end_timestamp[32];
        char trace_end_timestamp[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[2];
        COMTRACE_ANALYSIS_PROPERTY_INPUT attributes[4];
        size_t attribute_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_ENTITY_INPUT entity;
        COMTRACE_ANALYSIS_STATUS status;
        int count;

        count = snprintf(entity_id, sizeof(entity_id), "process-%lu-%llu",
            (unsigned long)lifetime->process_id, (unsigned long long)lifetime->generation);
        if (count < 0 || (size_t)count >= sizeof(entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(evidence_id, sizeof(evidence_id), "process-lifecycle-%lu-%llu",
            (unsigned long)lifetime->process_id, (unsigned long long)lifetime->generation);
        if (count < 0 || (size_t)count >= sizeof(evidence_id) ||
            !format_unsigned(process_id, sizeof(process_id), lifetime->process_id) ||
            !format_unsigned(generation, sizeof(generation), lifetime->generation)) {
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }

        identity[0].key = "process_id";
        identity[0].value = process_id;
        identity[1].key = "process_generation";
        identity[1].value = generation;

        if (lifetime->has_parent_process_id) {
            if (!format_unsigned(parent_process_id, sizeof(parent_process_id), lifetime->parent_process_id))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "parent_process_id";
            attributes[attribute_count++].value = parent_process_id;
        }
        attributes[attribute_count].key = "started_during_trace";
        attributes[attribute_count++].value = lifetime->started_during_trace ? "true" : "false";
        if (lifetime->has_first_seen_timestamp) {
            if (!format_signed(first_seen, sizeof(first_seen), lifetime->first_seen_timestamp))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "first_seen_timestamp";
            attributes[attribute_count++].value = first_seen;
        }
        if (lifetime->has_end_timestamp) {
            if (!format_signed(end_timestamp, sizeof(end_timestamp), lifetime->end_timestamp))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "end_timestamp";
            attributes[attribute_count++].value = end_timestamp;
        }
        if (lifetime->has_trace_end_timestamp) {
            if (!format_signed(trace_end_timestamp, sizeof(trace_end_timestamp), lifetime->trace_end_timestamp))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            if (attribute_count >= sizeof(attributes) / sizeof(attributes[0]))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "trace_end_timestamp";
            attributes[attribute_count++].value = trace_end_timestamp;
        }

        reference.source_id = source_id;
        evidence_ids[0] = evidence_id;
        evidence.evidence_id = evidence_id;
        evidence.kind = "correlation_result";
        evidence.source_references = &reference;
        evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence(document, &evidence);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

        entity.entity_id = entity_id;
        entity.type = "process";
        entity.evidence_ids = evidence_ids;
        entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &entity, identity, 2U, attributes, attribute_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}
