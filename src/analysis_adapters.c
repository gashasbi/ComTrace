#include "analysis_adapters.h"

#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <wchar.h>
#include <string.h>

static int format_guid(char *buffer, size_t capacity, const GUID *guid);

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


COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_raw_event_record(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const EVENT_RECORD *record,
    const char *source_id,
    unsigned long long record_index,
    unsigned long long timestamp_frequency,
    const char *timestamp_clock_domain)
{
    static const char hex[] = "0123456789abcdef";
    char evidence_id[64];
    char provider_id[40];
    char observed_value[160];
    char raw_value[4U + 64U * 2U + 1U];
    char notes[64];
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT reference_details;
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
    COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT evidence_details;
    size_t payload_length;
    size_t index;
    int count;

    if (document == NULL || record == NULL || source_id == NULL || source_id[0] == '\0' ||
        (record->UserDataLength != 0U && record->UserData == NULL) ||
        timestamp_frequency > (unsigned long long)LLONG_MAX) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    if (!format_guid(provider_id, sizeof(provider_id), &record->EventHeader.ProviderId))
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    count = snprintf(evidence_id, sizeof(evidence_id), "etl-event-%llu", record_index);
    if (count < 0 || (size_t)count >= sizeof(evidence_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    count = snprintf(observed_value, sizeof(observed_value),
        "pid=%lu;tid=%lu;event_id=%u;version=%u;opcode=%u;payload_bytes=%u",
        (unsigned long)record->EventHeader.ProcessId,
        (unsigned long)record->EventHeader.ThreadId,
        (unsigned int)record->EventHeader.EventDescriptor.Id,
        (unsigned int)record->EventHeader.EventDescriptor.Version,
        (unsigned int)record->EventHeader.EventDescriptor.Opcode,
        (unsigned int)record->UserDataLength);
    if (count < 0 || (size_t)count >= sizeof(observed_value)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    payload_length = record->UserDataLength;
    if (payload_length > 64U) payload_length = 64U;
    memcpy(raw_value, "hex:", 4U);
    for (index = 0U; index < payload_length; ++index) {
        raw_value[4U + index * 2U] = hex[((const BYTE *)record->UserData)[index] >> 4U];
        raw_value[5U + index * 2U] = hex[((const BYTE *)record->UserData)[index] & 0x0fU];
    }
    raw_value[4U + payload_length * 2U] = '\0';
    if (record->UserDataLength > payload_length)
        strcpy_s(notes, sizeof(notes), "Payload preview truncated to 64 bytes.");
    else
        notes[0] = '\0';

    memset(&reference, 0, sizeof(reference));
    reference.source_id = source_id;
    memset(&reference_details, 0, sizeof(reference_details));
    reference_details.has_record_index = 1;
    reference_details.record_index = record_index;
    reference_details.provider_id = provider_id;
    reference_details.has_event_id = 1;
    reference_details.event_id = record->EventHeader.EventDescriptor.Id;
    reference_details.has_event_version = 1;
    reference_details.event_version = record->EventHeader.EventDescriptor.Version;
    reference_details.has_timestamp = 1;
    reference_details.timestamp_value = record->EventHeader.TimeStamp.QuadPart;
    reference_details.timestamp_clock_domain = timestamp_clock_domain != NULL && timestamp_clock_domain[0] != '\0' ? timestamp_clock_domain : "unknown";
    if (timestamp_frequency != 0ULL) {
        reference_details.has_timestamp_frequency = 1;
        reference_details.timestamp_frequency = (long long)timestamp_frequency;
    }
    reference_details.raw_value = raw_value;

    memset(&evidence, 0, sizeof(evidence));
    evidence.evidence_id = evidence_id;
    evidence.kind = "raw_observation";
    evidence.source_references = &reference;
    evidence.source_reference_count = 1U;
    memset(&evidence_details, 0, sizeof(evidence_details));
    evidence_details.observed_value = observed_value;
    evidence_details.decoder_name = "comtrace.etw.raw-event";
    evidence_details.decoder_version = "1";
    evidence_details.notes = notes[0] != '\0' ? notes : NULL;

    return comtrace_analysis_document_add_evidence_full(
        document, &evidence, &reference_details, &evidence_details);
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
        COMTRACE_ANALYSIS_PROPERTY_INPUT attributes[5];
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
        evidence.kind = "comparison_result";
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

static const char *image_event_type_name(COMTRACE_IMAGE_EVENT_TYPE type)
{
    switch (type) {
    case COMTRACE_IMAGE_EVENT_LOAD: return "load";
    case COMTRACE_IMAGE_EVENT_UNLOAD: return "unload";
    case COMTRACE_IMAGE_EVENT_DC_START: return "dc_start";
    case COMTRACE_IMAGE_EVENT_DC_END: return "dc_end";
    default: return "unknown";
    }
}

static int image_path_to_utf8(const wchar_t *path, char **output)
{
    int required;
    char *value;

    *output = NULL;
    if (path == NULL) return 0;
    required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1,
        NULL, 0, NULL, NULL);
    if (required <= 0) return 0;
    value = (char *)malloc((size_t)required);
    if (value == NULL) return -1;
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1,
            value, required, NULL, NULL) != required) {
        free(value);
        return 0;
    }
    *output = value;
    return 1;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_image_lifecycle(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_IMAGE_LIFECYCLE_CATALOG *catalog,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *process_catalog)
{
    size_t index;

    if (document == NULL || catalog == NULL || process_catalog == NULL ||
        (catalog->count != 0U && catalog->items == NULL) ||
        (process_catalog->count != 0U && process_catalog->items == NULL)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    for (index = 0U; index < catalog->count; ++index) {
        const COMTRACE_IMAGE_EVENT *event = &catalog->items[index];
        char entity_id[96];
        char evidence_id[96];
        char process_id[32];
        char record_index[32];
        char image_base[32];
        char image_size[32];
        char image_checksum[32];
        char time_date_stamp[32];
        char default_base[32];
        char timestamp[32];
        char generation[32];
        char *path = NULL;
        int path_status;
        ULONGLONG process_generation = 0ULL;
        BOOL has_process_generation;
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[5];
        COMTRACE_ANALYSIS_PROPERTY_INPUT attributes[6];
        size_t identity_count = 0U;
        COMTRACE_ANALYSIS_ENTITY_INPUT entity;
        COMTRACE_ANALYSIS_STATUS status;
        const char *evidence_ids[1];
        int count;

        path_status = image_path_to_utf8(event->image_path, &path);
        if (path_status <= 0) {
            return path_status < 0 ?
                COMTRACE_ANALYSIS_ALLOCATION_FAILED : COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }

        count = snprintf(entity_id, sizeof(entity_id), "runtime-module-event-%llu",
            (unsigned long long)event->record_index);
        if (count < 0 || (size_t)count >= sizeof(entity_id)) {
            free(path);
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
        count = snprintf(evidence_id, sizeof(evidence_id), "etl-event-%llu",
            (unsigned long long)event->record_index);
        if (count < 0 || (size_t)count >= sizeof(evidence_id) ||
            !format_unsigned(process_id, sizeof(process_id), event->process_id) ||
            !format_unsigned(record_index, sizeof(record_index), event->record_index) ||
            !format_unsigned(image_size, sizeof(image_size), event->image_size) ||
            !format_unsigned(image_checksum, sizeof(image_checksum), event->image_checksum) ||
            !format_unsigned(time_date_stamp, sizeof(time_date_stamp), event->time_date_stamp) ||
            !format_signed(timestamp, sizeof(timestamp), event->timestamp)) {
            free(path);
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
        count = snprintf(image_base, sizeof(image_base), "0x%llX",
            (unsigned long long)event->image_base);
        if (count < 0 || (size_t)count >= sizeof(image_base)) {
            free(path);
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
        count = snprintf(default_base, sizeof(default_base), "0x%llX",
            (unsigned long long)event->default_base);
        if (count < 0 || (size_t)count >= sizeof(default_base)) {
            free(path);
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }

        identity[identity_count].key = "record_index";
        identity[identity_count++].value = record_index;
        identity[identity_count].key = "process_id";
        identity[identity_count++].value = process_id;
        identity[identity_count].key = "image_base";
        identity[identity_count++].value = image_base;
        identity[identity_count].key = "image_path";
        identity[identity_count++].value = path;

        has_process_generation = comtrace_process_lifecycle_resolve_generation(
            process_catalog, event->process_id, event->timestamp, &process_generation);
        if (has_process_generation) {
            if (!format_unsigned(generation, sizeof(generation), process_generation)) {
                free(path);
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            }
            identity[identity_count].key = "process_generation";
            identity[identity_count++].value = generation;
        }

        attributes[0].key = "event_type";
        attributes[0].value = image_event_type_name(event->type);
        attributes[1].key = "image_size";
        attributes[1].value = image_size;
        attributes[2].key = "image_checksum";
        attributes[2].value = image_checksum;
        attributes[3].key = "time_date_stamp";
        attributes[3].value = time_date_stamp;
        attributes[4].key = "default_base";
        attributes[4].value = default_base;
        attributes[5].key = "observed_timestamp_ticks";
        attributes[5].value = timestamp;

        evidence_ids[0] = evidence_id;
        memset(&entity, 0, sizeof(entity));
        entity.entity_id = entity_id;
        entity.type = "runtime_module_event";
        entity.evidence_ids = evidence_ids;
        entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &entity, identity, identity_count, attributes, 6U);

        if (status == COMTRACE_ANALYSIS_SUCCESS && has_process_generation) {
            char process_entity_id[96];
            char relationship_id[112];
            COMTRACE_ANALYSIS_RELATIONSHIP_INPUT relationship;
            int process_count = snprintf(process_entity_id, sizeof(process_entity_id),
                "process-%lu-%llu", (unsigned long)event->process_id,
                (unsigned long long)process_generation);
            int relationship_count = snprintf(relationship_id, sizeof(relationship_id),
                "process-module-observation-%llu", (unsigned long long)event->record_index);
            if (process_count < 0 || (size_t)process_count >= sizeof(process_entity_id) ||
                relationship_count < 0 || (size_t)relationship_count >= sizeof(relationship_id)) {
                status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            } else {
                memset(&relationship, 0, sizeof(relationship));
                relationship.relationship_id = relationship_id;
                relationship.source_entity_id = process_entity_id;
                relationship.target_entity_id = entity_id;
                relationship.type = "process_observes_runtime_module";
                relationship.state = "observed";
                relationship.confidence = "high";
                relationship.evidence_ids = evidence_ids;
                relationship.evidence_count = 1U;
                status = comtrace_analysis_document_add_relationship(document, &relationship);
            }
        }
        free(path);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}

static const char *graph_node_entity_type(COMTRACE_GRAPH_NODE_TYPE type)
{
    switch (type) {
    case COMTRACE_GRAPH_NODE_PROCESS: return "process";
    case COMTRACE_GRAPH_NODE_THREAD: return "thread";
    case COMTRACE_GRAPH_NODE_ACTIVITY:
    case COMTRACE_GRAPH_NODE_DDE_CONVERSATION_CORRELATION:
    case COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION: return "activity";
    case COMTRACE_GRAPH_NODE_CALL: return "call";
    case COMTRACE_GRAPH_NODE_COM_OBJECT:
    case COMTRACE_GRAPH_NODE_COM_LIFETIME_OBJECT: return "com_object";
    case COMTRACE_GRAPH_NODE_CLSID: return "clsid";
    case COMTRACE_GRAPH_NODE_IID: return "iid";
    case COMTRACE_GRAPH_NODE_IPID: return "ipid";
    case COMTRACE_GRAPH_NODE_RPC_CALL: return "rpc_call";
    case COMTRACE_GRAPH_NODE_RPC_INTERFACE: return "rpc_interface";
    case COMTRACE_GRAPH_NODE_DDE_CONVERSATION: return "dde_conversation";
    case COMTRACE_GRAPH_NODE_DDE_TRANSACTION: return "dde_transaction";
    case COMTRACE_GRAPH_NODE_DDE_CALLBACK: return "dde_callback";
    case COMTRACE_GRAPH_NODE_OLE_OPERATION: return "ole_operation";
    default: return NULL;
    }
}

static const char *graph_node_type_name(COMTRACE_GRAPH_NODE_TYPE type)
{
    switch (type) {
    case COMTRACE_GRAPH_NODE_PROCESS: return "process";
    case COMTRACE_GRAPH_NODE_THREAD: return "thread";
    case COMTRACE_GRAPH_NODE_ACTIVITY: return "activity";
    case COMTRACE_GRAPH_NODE_CALL: return "call";
    case COMTRACE_GRAPH_NODE_COM_OBJECT: return "com_object";
    case COMTRACE_GRAPH_NODE_COM_LIFETIME_OBJECT: return "com_lifetime_object";
    case COMTRACE_GRAPH_NODE_CLSID: return "clsid";
    case COMTRACE_GRAPH_NODE_IID: return "iid";
    case COMTRACE_GRAPH_NODE_IPID: return "ipid";
    case COMTRACE_GRAPH_NODE_RPC_CALL: return "rpc_call";
    case COMTRACE_GRAPH_NODE_RPC_INTERFACE: return "rpc_interface";
    case COMTRACE_GRAPH_NODE_DDE_CONVERSATION: return "dde_conversation";
    case COMTRACE_GRAPH_NODE_DDE_TRANSACTION: return "dde_transaction";
    case COMTRACE_GRAPH_NODE_DDE_CONVERSATION_CORRELATION: return "dde_conversation_correlation";
    case COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION: return "dde_transaction_correlation";
    case COMTRACE_GRAPH_NODE_OLE_OPERATION: return "ole_operation";
    case COMTRACE_GRAPH_NODE_DDE_CALLBACK: return "dde_callback";
    default: return NULL;
    }
}

static const char *graph_edge_relationship_type(COMTRACE_GRAPH_EDGE_TYPE type)
{
    switch (type) {
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD: return "process_owns_thread";
    case COMTRACE_GRAPH_EDGE_PROCESS_CALLS_PROCESS: return "process_calls_process";
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_CALL: return "thread_initiates_call";
    case COMTRACE_GRAPH_EDGE_CALL_TARGETS_THREAD: return "call_targets_thread";
    case COMTRACE_GRAPH_EDGE_THREAD_HAS_ACTIVITY: return "thread_has_activity";
    case COMTRACE_GRAPH_EDGE_ACTIVITY_RELATED_TO: return "activity_related_to";
    case COMTRACE_GRAPH_EDGE_CALL_HAS_ACTIVITY: return "call_has_activity";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_OBJECT: return "process_owns_object";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_LIFETIME_OBJECT: return "process_owns_lifetime_object";
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_HAS_CLSID: return "lifetime_object_has_clsid";
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_EXPOSES_IID: return "lifetime_object_exposes_iid";
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_HAS_ACTIVITY: return "lifetime_object_has_activity";
    case COMTRACE_GRAPH_EDGE_CALL_USES_OBJECT: return "call_uses_object";
    case COMTRACE_GRAPH_EDGE_OBJECT_HAS_CLSID: return "object_has_clsid";
    case COMTRACE_GRAPH_EDGE_OBJECT_HAS_IPID: return "object_has_ipid";
    case COMTRACE_GRAPH_EDGE_IPID_SUPPORTS_IID: return "ipid_supports_iid";
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_MAPS_TO_NATIVE_OBJECT: return "lifetime_object_maps_to_native_object";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_RPC_CALL: return "process_owns_rpc_call";
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_RPC_CALL: return "thread_initiates_rpc_call";
    case COMTRACE_GRAPH_EDGE_RPC_CALL_HAS_ACTIVITY: return "rpc_call_has_activity";
    case COMTRACE_GRAPH_EDGE_RPC_CALL_USES_INTERFACE: return "rpc_call_uses_interface";
    case COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_RPC_CALL: return "rpc_call_correlates_with_rpc_call";
    case COMTRACE_GRAPH_EDGE_PROCESS_COMPLETES_RPC_CALL: return "process_completes_rpc_call";
    case COMTRACE_GRAPH_EDGE_THREAD_COMPLETES_RPC_CALL: return "thread_completes_rpc_call";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_CONVERSATION: return "process_owns_dde_conversation";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_TRANSACTION: return "process_owns_dde_transaction";
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_DDE_TRANSACTION: return "thread_initiates_dde_transaction";
    case COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_IN_CONVERSATION: return "dde_transaction_in_conversation";
    case COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_HAS_CORRELATION: return "dde_transaction_has_correlation";
    case COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_EXCHANGES_WITH: return "dde_transaction_exchanges_with";
    case COMTRACE_GRAPH_EDGE_DDE_CONVERSATION_CORRELATES_WITH: return "dde_conversation_correlates_with";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_OLE_OPERATION: return "process_owns_ole_operation";
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_OLE_OPERATION: return "thread_initiates_ole_operation";
    case COMTRACE_GRAPH_EDGE_OLE_OPERATION_HAS_ACTIVITY: return "ole_operation_has_activity";
    case COMTRACE_GRAPH_EDGE_OBJECT_EXPOSES_IID: return "object_exposes_iid";
    case COMTRACE_GRAPH_EDGE_OLE_OPERATION_USES_DATA_OBJECT: return "ole_operation_uses_data_object";
    case COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_COM_CALL: return "rpc_call_correlates_with_com_call";
    case COMTRACE_GRAPH_EDGE_PROCESS_OBSERVES_OLE_OPERATION: return "process_observes_ole_operation";
    case COMTRACE_GRAPH_EDGE_THREAD_COMPLETES_OLE_OPERATION: return "thread_completes_ole_operation";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_CALLBACK: return "process_owns_dde_callback";
    case COMTRACE_GRAPH_EDGE_THREAD_RECEIVES_DDE_CALLBACK: return "thread_receives_dde_callback";
    case COMTRACE_GRAPH_EDGE_DDE_CALLBACK_HAS_CORRELATION: return "dde_callback_has_correlation";
    default: return NULL;
    }
}

static int format_guid(char *buffer, size_t capacity, const GUID *guid)
{
    int count = snprintf(buffer, capacity,
        "%08lX-%04hX-%04hX-%02X%02X-%02X%02X%02X%02X%02X%02X",
        (unsigned long)guid->Data1, (unsigned short)guid->Data2,
        (unsigned short)guid->Data3, (unsigned int)guid->Data4[0],
        (unsigned int)guid->Data4[1], (unsigned int)guid->Data4[2],
        (unsigned int)guid->Data4[3], (unsigned int)guid->Data4[4],
        (unsigned int)guid->Data4[5], (unsigned int)guid->Data4[6],
        (unsigned int)guid->Data4[7]);
    return count == 36 && (size_t)count < capacity;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_relationship_graph(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_RELATIONSHIP_GRAPH *graph,
    const char *source_id)
{
    size_t index;
    if (document == NULL || graph == NULL || source_id == NULL || source_id[0] == '\0' ||
        (graph->node_count != 0U && graph->nodes == NULL) ||
        (graph->edge_count != 0U && graph->edges == NULL)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    for (index = 0U; index < graph->node_count; ++index) {
        const COMTRACE_GRAPH_NODE *node = &graph->nodes[index];
        const char *entity_type = graph_node_entity_type(node->type);
        const char *node_type_name = graph_node_type_name(node->type);
        char entity_id[64];
        char evidence_id[80];
        char process_id[32], thread_id[32], generation[32], value[32];
        char guid[40], related_guid[40], label[512], observation_count[32];
        char first_seen[32], last_seen[32];
        wchar_t bounded_label[129];
        size_t label_length = 0U;
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[6];
        COMTRACE_ANALYSIS_PROPERTY_INPUT attributes[8];
        size_t identity_count = 0U, attribute_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_ENTITY_INPUT entity;
        int count;
        int converted;

        if (entity_type == NULL || node_type_name == NULL) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(entity_id, sizeof(entity_id), "graph-node-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(evidence_id, sizeof(evidence_id), "graph-node-evidence-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(evidence_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

        if (node->process_id != 0U) {
            if (!format_unsigned(process_id, sizeof(process_id), node->process_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "process_id";
            identity[identity_count++].value = process_id;
        }
        if (node->thread_id != 0U) {
            if (!format_unsigned(thread_id, sizeof(thread_id), node->thread_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "thread_id";
            identity[identity_count++].value = thread_id;
        }
        if (node->has_process_generation) {
            if (!format_unsigned(generation, sizeof(generation), node->process_generation)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "process_generation";
            identity[identity_count++].value = generation;
        }
        if (node->has_guid) {
            if (!format_guid(guid, sizeof(guid), &node->guid)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "guid";
            identity[identity_count++].value = guid;
        }
        if (node->has_related_guid) {
            if (!format_guid(related_guid, sizeof(related_guid), &node->related_guid)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "related_guid";
            identity[identity_count++].value = related_guid;
        }
        if (node->value != 0ULL) {
            if (!format_unsigned(value, sizeof(value), node->value)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "value";
            identity[identity_count++].value = value;
        }

        attributes[attribute_count].key = "graph_node_type";
        attributes[attribute_count++].value = node_type_name;
        while (label_length < 128U && node->label[label_length] != L'\0') ++label_length;
        if (label_length == 128U) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        if (label_length != 0U) {
            wmemcpy(bounded_label, node->label, label_length);
            bounded_label[label_length] = L'\0';
            converted = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, bounded_label, -1,
                label, (int)sizeof(label), NULL, NULL);
            if (converted <= 0) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "label";
            attributes[attribute_count++].value = label;
        }
        if (!format_unsigned(observation_count, sizeof(observation_count), node->observation_count))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        attributes[attribute_count].key = "observation_count";
        attributes[attribute_count++].value = observation_count;
        if (node->has_observed_timestamp) {
            if (!format_signed(first_seen, sizeof(first_seen), node->first_seen_timestamp) ||
                !format_signed(last_seen, sizeof(last_seen), node->last_seen_timestamp))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "first_seen_timestamp";
            attributes[attribute_count++].value = first_seen;
            attributes[attribute_count].key = "last_seen_timestamp";
            attributes[attribute_count++].value = last_seen;
        }
        attributes[attribute_count].key = "ambiguous_guid";
        attributes[attribute_count++].value = node->has_ambiguous_guid ? "true" : "false";
        attributes[attribute_count].key = "ambiguous_related_guid";
        attributes[attribute_count++].value = node->has_ambiguous_related_guid ? "true" : "false";
        attributes[attribute_count].key = "has_data_object_iid";
        attributes[attribute_count++].value = node->has_data_object_iid ? "true" : "false";

        reference.source_id = source_id;
        evidence_ids[0] = evidence_id;
        evidence.evidence_id = evidence_id;
        evidence.kind = "correlation_result";
        evidence.source_references = &reference;
        evidence.source_reference_count = 1U;
        {
            COMTRACE_ANALYSIS_STATUS status = comtrace_analysis_document_add_evidence(document, &evidence);
            if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        }
        entity.entity_id = entity_id;
        entity.type = entity_type;
        entity.evidence_ids = evidence_ids;
        entity.evidence_count = 1U;
        {
            COMTRACE_ANALYSIS_STATUS status = comtrace_analysis_document_add_entity_full(
                document, &entity, identity, identity_count, attributes, attribute_count);
            if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        }
    }

    for (index = 0U; index < graph->edge_count; ++index) {
        const COMTRACE_GRAPH_EDGE *edge = &graph->edges[index];
        const char *relationship_type = graph_edge_relationship_type(edge->type);
        char relationship_id[64];
        char evidence_id[80];
        char source_entity_id[64];
        char target_entity_id[64];
        char edge_type_name[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT attributes[1];
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
        COMTRACE_ANALYSIS_RELATIONSHIP_INPUT relationship;
        const char *evidence_ids[1];
        int count;
        COMTRACE_ANALYSIS_STATUS status;

        if (relationship_type == NULL || edge->source_index >= graph->node_count ||
            edge->target_index >= graph->node_count) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(relationship_id, sizeof(relationship_id), "graph-edge-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(relationship_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(evidence_id, sizeof(evidence_id), "graph-edge-evidence-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(evidence_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(source_entity_id, sizeof(source_entity_id), "graph-node-%zu", edge->source_index);
        if (count < 0 || (size_t)count >= sizeof(source_entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(target_entity_id, sizeof(target_entity_id), "graph-node-%zu", edge->target_index);
        if (count < 0 || (size_t)count >= sizeof(target_entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(edge_type_name, sizeof(edge_type_name), "%d", (int)edge->type);
        if (count < 0 || (size_t)count >= sizeof(edge_type_name)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

        reference.source_id = source_id;
        evidence.evidence_id = evidence_id;
        evidence.kind = "correlation_result";
        evidence.source_references = &reference;
        evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence(document, &evidence);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

        attributes[0].key = "graph_edge_type";
        attributes[0].value = edge_type_name;
        evidence_ids[0] = evidence_id;
        relationship.relationship_id = relationship_id;
        relationship.source_entity_id = source_entity_id;
        relationship.target_entity_id = target_entity_id;
        relationship.type = relationship_type;
        relationship.state = "inferred";
        relationship.confidence = "unknown";
        relationship.evidence_ids = evidence_ids;
        relationship.evidence_count = 1U;
        relationship.attributes = attributes;
        relationship.attribute_count = 1U;
        status = comtrace_analysis_document_add_relationship(document, &relationship);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}

static const char *com_match_type_name(COMTRACE_TIMELINE_MATCH_TYPE type)
{
    switch (type) {
    case COMTRACE_TIMELINE_MATCH_NONE: return "none";
    case COMTRACE_TIMELINE_MATCH_CALL_TRACE_ID: return "call_trace_id";
    case COMTRACE_TIMELINE_MATCH_ACTIVITY_ID: return "activity_id";
    case COMTRACE_TIMELINE_MATCH_PROCESS_THREAD: return "process_thread";
    default: return "unknown";
    }
}

static int wide_to_utf8(const wchar_t *input, char *output, size_t capacity)
{
    int converted;
    if (input == NULL || output == NULL || capacity > (size_t)INT_MAX) return 0;
    converted = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input, -1,
        output, (int)capacity, NULL, NULL);
    return converted > 0;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_com_timeline(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_TIMELINE *timeline,
    const char *source_id,
    const char *timestamp_clock_domain)
{
    size_t index;
    if (document == NULL || timeline == NULL || source_id == NULL || source_id[0] == '\0' ||
        (timeline->record_count != 0U && timeline->records == NULL)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_TIMELINE_RECORD *record = &timeline->records[index];
        char entity_id[64], evidence_id[80], operation[512];
        char process_id[32], thread_id[32], call_trace_id[32], oid[32];
        char clsid[40], iid[40], ipid[40], activity_id[40], related_activity_id[40];
        char start_timestamp[32], stop_timestamp[32], duration[32], hresult[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[9], attributes[8];
        size_t identity_count = 0U, attribute_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT reference_details;
        COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT evidence_details;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
        COMTRACE_ANALYSIS_ENTITY_INPUT entity;
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_STATUS status;
        int count;

        count = snprintf(entity_id, sizeof(entity_id), "com-call-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(evidence_id, sizeof(evidence_id), "com-call-evidence-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(evidence_id) ||
            !wide_to_utf8(record->operation, operation, sizeof(operation))) {
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
        if (record->process_id != 0U) {
            if (!format_unsigned(process_id, sizeof(process_id), record->process_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "process_id";
            identity[identity_count++].value = process_id;
        }
        if (record->thread_id != 0U) {
            if (!format_unsigned(thread_id, sizeof(thread_id), record->thread_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "thread_id";
            identity[identity_count++].value = thread_id;
        }
        if (record->has_call_trace_id) {
            if (!format_unsigned(call_trace_id, sizeof(call_trace_id), record->call_trace_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "call_trace_id";
            identity[identity_count++].value = call_trace_id;
        }
        if (record->has_object_identity) {
            const COMTRACE_COM_OBJECT_IDENTITY *object = &record->object_identity;
            if (object->has_oid) {
                if (!format_unsigned(oid, sizeof(oid), object->oid)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                identity[identity_count].key = "oid";
                identity[identity_count++].value = oid;
            }
            if (object->has_clsid) {
                if (!format_guid(clsid, sizeof(clsid), &object->clsid)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                identity[identity_count].key = "clsid";
                identity[identity_count++].value = clsid;
            }
            if (object->has_iid) {
                if (!format_guid(iid, sizeof(iid), &object->iid)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                identity[identity_count].key = "iid";
                identity[identity_count++].value = iid;
            }
            if (object->has_ipid) {
                if (!format_guid(ipid, sizeof(ipid), &object->ipid)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                identity[identity_count].key = "ipid";
                identity[identity_count++].value = ipid;
            }
        }
        if (record->has_activity_ids && record->activity_ids.has_activity_id) {
            if (!format_guid(activity_id, sizeof(activity_id), &record->activity_ids.activity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "activity_id";
            identity[identity_count++].value = activity_id;
        }
        if (record->has_activity_ids && record->activity_ids.has_related_activity_id) {
            if (!format_guid(related_activity_id, sizeof(related_activity_id),
                &record->activity_ids.related_activity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "related_activity_id";
            identity[identity_count++].value = related_activity_id;
        }

        attributes[attribute_count].key = "operation";
        attributes[attribute_count++].value = operation;
        attributes[attribute_count].key = "match_type";
        attributes[attribute_count++].value = com_match_type_name(record->match_type);
        attributes[attribute_count].key = "has_start";
        attributes[attribute_count++].value = record->has_start ? "true" : "false";
        if (record->has_start) {
            if (!format_unsigned(start_timestamp, sizeof(start_timestamp), record->start_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "start_timestamp";
            attributes[attribute_count++].value = start_timestamp;
        }
        attributes[attribute_count].key = "has_stop";
        attributes[attribute_count++].value = record->has_stop ? "true" : "false";
        if (record->has_stop) {
            if (!format_unsigned(stop_timestamp, sizeof(stop_timestamp), record->stop_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "stop_timestamp";
            attributes[attribute_count++].value = stop_timestamp;
        }
        if (record->has_duration) {
            if (!format_unsigned(duration, sizeof(duration), record->duration_ticks)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "duration_ticks";
            attributes[attribute_count++].value = duration;
        }
        if (record->has_hresult) {
            if (!format_signed(hresult, sizeof(hresult), (long long)record->hresult)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            if (attribute_count >= sizeof(attributes) / sizeof(attributes[0])) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "hresult";
            attributes[attribute_count++].value = hresult;
        }

        reference.source_id = source_id;
        memset(&reference_details, 0, sizeof(reference_details));
        reference_details.has_record_index = 1;
        reference_details.record_index = (unsigned long long)index;
        reference_details.has_timestamp = record->has_start || record->has_stop;
        if (reference_details.has_timestamp &&
            (record->has_start ? record->start_timestamp : record->stop_timestamp) > (ULONGLONG)LLONG_MAX)
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        reference_details.timestamp_value = (long long)(record->has_start ?
            record->start_timestamp : record->stop_timestamp);
        reference_details.timestamp_clock_domain = timestamp_clock_domain != NULL && timestamp_clock_domain[0] != '\0' ? timestamp_clock_domain : "unknown";
        reference_details.raw_value = operation;
        evidence_details.observed_value = operation;
        evidence_details.decoder_name = "ComTrace.ComTimeline";
        evidence_details.decoder_version = "1";
        evidence_details.notes = record->has_duration ? "Matched COM call timeline record" :
            "Partial or unmatched COM call timeline record";
        evidence.evidence_id = evidence_id;
        evidence.kind = "decoded_field";
        evidence.source_references = &reference;
        evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence_full(
            document, &evidence, &reference_details, &evidence_details);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

        evidence_ids[0] = evidence_id;
        entity.entity_id = entity_id;
        entity.type = "call";
        entity.evidence_ids = evidence_ids;
        entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &entity, identity, identity_count, attributes, attribute_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}

static const char *rpc_match_type_name(COMTRACE_RPC_TIMELINE_MATCH_TYPE type)
{
    switch (type) {
    case COMTRACE_RPC_TIMELINE_MATCH_NONE: return "none";
    case COMTRACE_RPC_TIMELINE_MATCH_ACTIVITY_ID: return "activity_id";
    case COMTRACE_RPC_TIMELINE_MATCH_RELATED_ACTIVITY_ID: return "related_activity_id";
    case COMTRACE_RPC_TIMELINE_MATCH_PROCESS_THREAD: return "process_thread";
    default: return "unknown";
    }
}

static const char *rpc_role_name(COMTRACE_RPC_ROLE role)
{
    switch (role) {
    case COMTRACE_RPC_ROLE_CLIENT: return "client";
    case COMTRACE_RPC_ROLE_SERVER: return "server";
    case COMTRACE_RPC_ROLE_FUNCTION: return "function";
    default: return "unknown";
    }
}

static const char *rpc_location_name(COMTRACE_RPC_LOCATION location)
{
    switch (location) {
    case COMTRACE_RPC_LOCATION_LOCAL: return "local";
    case COMTRACE_RPC_LOCATION_NETWORK: return "network";
    default: return "unknown";
    }
}

static const char *ole_match_type_name(COMTRACE_OLE_TIMELINE_MATCH_TYPE type)
{
    switch (type) {
    case COMTRACE_OLE_TIMELINE_MATCH_NONE: return "none";
    case COMTRACE_OLE_TIMELINE_MATCH_ACTIVITY_ID: return "activity_id";
    case COMTRACE_OLE_TIMELINE_MATCH_PROCESS_THREAD: return "process_thread";
    case COMTRACE_OLE_TIMELINE_MATCH_RELATED_ACTIVITY_ID: return "related_activity_id";
    default: return "unknown";
    }
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_rpc_timeline(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_RPC_TIMELINE *timeline,
    const char *source_id,
    const char *timestamp_clock_domain)
{
    size_t index;
    if (document == NULL || timeline == NULL || source_id == NULL || source_id[0] == '\0' ||
        (timeline->record_count != 0U && timeline->records == NULL))
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record = &timeline->records[index];
        char entity_id[64], evidence_id[80], operation[256], protocol[256], address[512], endpoint[512];
        char pid[32], tid[32], procedure[32], status_value[32], interface_id[40], activity[40], related_activity[40];
        char start[32], stop[32], duration[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[6], attributes[20];
        size_t identity_count = 0U, attribute_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT reference_details;
        COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT evidence_details;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
        COMTRACE_ANALYSIS_ENTITY_INPUT entity;
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_STATUS status;
        int count;

        count = snprintf(entity_id, sizeof(entity_id), "rpc-call-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(evidence_id, sizeof(evidence_id), "rpc-call-evidence-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(evidence_id) ||
            !wide_to_utf8(record->operation, operation, sizeof(operation)) ||
            !wide_to_utf8(record->protocol, protocol, sizeof(protocol)) ||
            !wide_to_utf8(record->network_address, address, sizeof(address)) ||
            !wide_to_utf8(record->endpoint, endpoint, sizeof(endpoint)))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

        if (!format_unsigned(pid, sizeof(pid), record->process_id) ||
            !format_unsigned(tid, sizeof(tid), record->thread_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[identity_count].key = "process_id";
        identity[identity_count++].value = pid;
        identity[identity_count].key = "thread_id";
        identity[identity_count++].value = tid;
        if (record->has_interface_uuid) {
            if (!format_guid(interface_id, sizeof(interface_id), &record->interface_uuid)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "interface_uuid";
            identity[identity_count++].value = interface_id;
        }
        if (record->has_procedure_number) {
            if (!format_unsigned(procedure, sizeof(procedure), record->procedure_number)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "procedure_number";
            identity[identity_count++].value = procedure;
        }
        if (record->has_activity_id) {
            if (!format_guid(activity, sizeof(activity), &record->activity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "activity_id";
            identity[identity_count++].value = activity;
        }
        if (record->has_related_activity_id) {
            if (!format_guid(related_activity, sizeof(related_activity), &record->related_activity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "related_activity_id";
            identity[identity_count++].value = related_activity;
        }

        attributes[attribute_count].key = "operation";
        attributes[attribute_count++].value = operation;
        attributes[attribute_count].key = "match_type";
        attributes[attribute_count++].value = rpc_match_type_name(record->match_type);
        attributes[attribute_count].key = "role";
        attributes[attribute_count++].value = rpc_role_name(record->role);
        attributes[attribute_count].key = "location";
        attributes[attribute_count++].value = rpc_location_name(record->location);
        attributes[attribute_count].key = "protocol";
        attributes[attribute_count++].value = protocol;
        attributes[attribute_count].key = "network_address";
        attributes[attribute_count++].value = address;
        attributes[attribute_count].key = "endpoint";
        attributes[attribute_count++].value = endpoint;
        attributes[attribute_count].key = "has_start";
        attributes[attribute_count++].value = record->has_start ? "true" : "false";
        if (record->has_start) {
            if (!format_unsigned(start, sizeof(start), record->start_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "start_timestamp";
            attributes[attribute_count++].value = start;
        }
        attributes[attribute_count].key = "has_stop";
        attributes[attribute_count++].value = record->has_stop ? "true" : "false";
        if (record->has_stop) {
            if (!format_unsigned(stop, sizeof(stop), record->stop_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "stop_timestamp";
            attributes[attribute_count++].value = stop;
        }
        if (record->has_duration) {
            if (!format_unsigned(duration, sizeof(duration), record->duration_ticks)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "duration_ticks";
            attributes[attribute_count++].value = duration;
        }
        if (record->has_status) {
            if (!format_unsigned(status_value, sizeof(status_value), record->status)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "status";
            attributes[attribute_count++].value = status_value;
            attributes[attribute_count].key = "status_is_failure";
            attributes[attribute_count++].value = record->status_is_failure ? "true" : "false";
        }
        attributes[attribute_count].key = "invalid_duration_order";
        attributes[attribute_count++].value = record->invalid_duration_order ? "true" : "false";
        attributes[attribute_count].key = "ambiguous_match";
        attributes[attribute_count++].value = record->ambiguous_match ? "true" : "false";
        attributes[attribute_count].key = "endpoint_match_ambiguous";
        attributes[attribute_count++].value = record->endpoint_match_ambiguous ? "true" : "false";
        attributes[attribute_count].key = "com_operation_match_ambiguous";
        attributes[attribute_count++].value = record->com_operation_match_ambiguous ? "true" : "false";

        reference.source_id = source_id;
        memset(&reference_details, 0, sizeof(reference_details));
        reference_details.has_record_index = 1;
        reference_details.record_index = (unsigned long long)index;
        reference_details.has_timestamp = record->has_start || record->has_stop;
        if (reference_details.has_timestamp) {
            ULONGLONG timestamp = record->has_start ? record->start_timestamp : record->stop_timestamp;
            if (timestamp > (ULONGLONG)LLONG_MAX) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            reference_details.timestamp_value = (long long)timestamp;
            reference_details.timestamp_clock_domain = timestamp_clock_domain != NULL && timestamp_clock_domain[0] != '\0' ? timestamp_clock_domain : "unknown";
        }
        reference_details.raw_value = operation;
        evidence_details.observed_value = operation;
        evidence_details.decoder_name = "ComTrace.RpcTimeline";
        evidence_details.decoder_version = "1";
        evidence_details.notes = record->invalid_duration_order ? "RPC timeline contains invalid duration order" :
            (record->ambiguous_match ? "RPC timeline match is ambiguous" : "RPC timeline record");
        evidence.evidence_id = evidence_id;
        evidence.kind = "decoded_field";
        evidence.source_references = &reference;
        evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence_full(document, &evidence,
            &reference_details, &evidence_details);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        evidence_ids[0] = evidence_id;
        entity.entity_id = entity_id;
        entity.type = "rpc_call";
        entity.evidence_ids = evidence_ids;
        entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &entity, identity, identity_count, attributes, attribute_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }

    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record = &timeline->records[index];
        size_t target_index;
        char relationship_id[80], source_entity_id[64], target_entity_id[64];
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_RELATIONSHIP_INPUT relationship;
        COMTRACE_ANALYSIS_STATUS status;
        if (record->has_correlated_record) {
            target_index = record->correlated_record_index;
            if (target_index >= timeline->record_count || target_index == index)
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            {
                int reciprocal = timeline->records[target_index].has_correlated_record &&
                    timeline->records[target_index].correlated_record_index == index;
                if (!reciprocal || index < target_index) {
                int a = snprintf(relationship_id, sizeof(relationship_id), "rpc-correlation-%zu-%zu",
                    index < target_index ? index : target_index,
                    index < target_index ? target_index : index);
                int b = snprintf(source_entity_id, sizeof(source_entity_id), "rpc-call-%zu", index);
                int c = snprintf(target_entity_id, sizeof(target_entity_id), "rpc-call-%zu", target_index);
                char evidence_id[80];
                int d = snprintf(evidence_id, sizeof(evidence_id), "rpc-call-evidence-%zu", index);
                if (a < 0 || (size_t)a >= sizeof(relationship_id) || b < 0 ||
                    (size_t)b >= sizeof(source_entity_id) || c < 0 ||
                    (size_t)c >= sizeof(target_entity_id) || d < 0 ||
                    (size_t)d >= sizeof(evidence_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                evidence_ids[0] = evidence_id;
                relationship.relationship_id = relationship_id;
                relationship.source_entity_id = source_entity_id;
                relationship.target_entity_id = target_entity_id;
                relationship.type = "rpc_call_correlates_with_rpc_call";
                relationship.confidence = "unknown";
                relationship.evidence_ids = evidence_ids;
                relationship.evidence_count = 1U;
                relationship.attributes = NULL;
                relationship.attribute_count = 0U;
                relationship.state = (record->ambiguous_match ||
                    timeline->records[target_index].ambiguous_match) ? "ambiguous" : "inferred";
                status = comtrace_analysis_document_add_relationship(document, &relationship);
                if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
                }
            }
        }
        if (record->has_com_operation) {
            int a = snprintf(relationship_id, sizeof(relationship_id), "rpc-com-correlation-%zu", index);
            int b = snprintf(source_entity_id, sizeof(source_entity_id), "rpc-call-%zu", index);
            int c = snprintf(target_entity_id, sizeof(target_entity_id), "com-call-%zu", record->com_operation_index);
            char evidence_id[80];
            int d = snprintf(evidence_id, sizeof(evidence_id), "rpc-call-evidence-%zu", index);
            if (a < 0 || (size_t)a >= sizeof(relationship_id) || b < 0 ||
                (size_t)b >= sizeof(source_entity_id) || c < 0 ||
                (size_t)c >= sizeof(target_entity_id) || d < 0 ||
                (size_t)d >= sizeof(evidence_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            evidence_ids[0] = evidence_id;
            relationship.relationship_id = relationship_id;
            relationship.source_entity_id = source_entity_id;
            relationship.target_entity_id = target_entity_id;
            relationship.type = "rpc_call_correlates_with_com_call";
            relationship.state = record->com_operation_match_ambiguous ? "ambiguous" : "inferred";
            relationship.confidence = "unknown";
            relationship.evidence_ids = evidence_ids;
            relationship.evidence_count = 1U;
            relationship.attributes = NULL;
            relationship.attribute_count = 0U;
            status = comtrace_analysis_document_add_relationship(document, &relationship);
            if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        }
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_ole_timeline(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_OLE_TIMELINE *timeline,
    const char *source_id,
    const char *timestamp_clock_domain)
{
    size_t index;
    if (document == NULL || timeline == NULL || source_id == NULL || source_id[0] == '\0' ||
        (timeline->record_count != 0U && timeline->records == NULL))
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_OLE_TIMELINE_RECORD *record = &timeline->records[index];
        char entity_id[64], evidence_id[80], operation[512];
        char pid[32], tid[32], activity[40], related_activity[40], start[32], stop[32], duration[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[4], attributes[10];
        size_t identity_count = 0U, attribute_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT reference_details;
        COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT evidence_details;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
        COMTRACE_ANALYSIS_ENTITY_INPUT entity;
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_STATUS status;
        int count;
        count = snprintf(entity_id, sizeof(entity_id), "ole-operation-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(evidence_id, sizeof(evidence_id), "ole-operation-evidence-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(evidence_id) ||
            !wide_to_utf8(record->operation, operation, sizeof(operation)) ||
            !format_unsigned(pid, sizeof(pid), record->process_id) ||
            !format_unsigned(tid, sizeof(tid), record->thread_id))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[identity_count].key = "process_id";
        identity[identity_count++].value = pid;
        identity[identity_count].key = "thread_id";
        identity[identity_count++].value = tid;
        if (record->has_activity_id) {
            if (!format_guid(activity, sizeof(activity), &record->activity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "activity_id";
            identity[identity_count++].value = activity;
        }
        if (record->has_related_activity_id) {
            if (!format_guid(related_activity, sizeof(related_activity), &record->related_activity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "related_activity_id";
            identity[identity_count++].value = related_activity;
        }
        attributes[attribute_count].key = "operation";
        attributes[attribute_count++].value = operation;
        attributes[attribute_count].key = "match_type";
        attributes[attribute_count++].value = ole_match_type_name(record->match_type);
        attributes[attribute_count].key = "has_start";
        attributes[attribute_count++].value = record->has_start ? "true" : "false";
        if (record->has_start) {
            if (!format_unsigned(start, sizeof(start), record->start_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "start_timestamp";
            attributes[attribute_count++].value = start;
        }
        attributes[attribute_count].key = "has_stop";
        attributes[attribute_count++].value = record->has_stop ? "true" : "false";
        if (record->has_stop) {
            if (!format_unsigned(stop, sizeof(stop), record->stop_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "stop_timestamp";
            attributes[attribute_count++].value = stop;
        }
        if (record->has_duration) {
            if (!format_unsigned(duration, sizeof(duration), record->duration_ticks)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "duration_ticks";
            attributes[attribute_count++].value = duration;
        }
        attributes[attribute_count].key = "invalid_duration_order";
        attributes[attribute_count++].value = record->invalid_duration_order ? "true" : "false";
        attributes[attribute_count].key = "ambiguous_match";
        attributes[attribute_count++].value = record->ambiguous_match ? "true" : "false";

        reference.source_id = source_id;
        memset(&reference_details, 0, sizeof(reference_details));
        reference_details.has_record_index = 1;
        reference_details.record_index = (unsigned long long)index;
        reference_details.has_timestamp = record->has_start || record->has_stop;
        if (reference_details.has_timestamp) {
            ULONGLONG timestamp = record->has_start ? record->start_timestamp : record->stop_timestamp;
            if (timestamp > (ULONGLONG)LLONG_MAX) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            reference_details.timestamp_value = (long long)timestamp;
            reference_details.timestamp_clock_domain = timestamp_clock_domain != NULL && timestamp_clock_domain[0] != '\0' ? timestamp_clock_domain : "unknown";
        }
        reference_details.raw_value = operation;
        evidence_details.observed_value = operation;
        evidence_details.decoder_name = "ComTrace.OleTimeline";
        evidence_details.decoder_version = "1";
        evidence_details.notes = record->invalid_duration_order ? "OLE timeline contains invalid duration order" :
            (record->ambiguous_match ? "OLE timeline match is ambiguous" : "OLE timeline record");
        evidence.evidence_id = evidence_id;
        evidence.kind = "decoded_field";
        evidence.source_references = &reference;
        evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence_full(document, &evidence,
            &reference_details, &evidence_details);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        evidence_ids[0] = evidence_id;
        entity.entity_id = entity_id;
        entity.type = "ole_operation";
        entity.evidence_ids = evidence_ids;
        entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &entity, identity, identity_count, NULL, 0U);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_dde_timeline(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_DDE_TIMELINE *timeline,
    const char *source_id,
    const char *timestamp_clock_domain)
{
    size_t index;
    if (document == NULL || timeline == NULL || source_id == NULL || source_id[0] == '\0' ||
        (timeline->record_count != 0U && timeline->records == NULL) ||
        (timeline->exchange_count != 0U && timeline->exchanges == NULL))
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_DDE_TIMELINE_RECORD *record = &timeline->records[index];
        const char *type = record->transaction_instance_id != 0ULL ? "dde_transaction" :
            (record->conversation_id != 0ULL ? "dde_conversation" : "dde_callback");
        char entity_id[64], evidence_id[80], pid[32], tid[32], instance[32], conversation[32];
        char conversation_correlation[32], transaction[32], correlation[32], transaction_id[32];
        char item[1024], service[1024], topic[1024], result[32], duration[32];
        char transaction_type[32], format[32], data_size[32], start[32], completion[32];
        char callback[32], opened[32], closed[32], close_result[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[8], attributes[20];
        size_t identity_count = 0U, attribute_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT reference_details;
        COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT evidence_details;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
        COMTRACE_ANALYSIS_ENTITY_INPUT entity;
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_STATUS status;
        int count;
        count = snprintf(entity_id, sizeof(entity_id), "dde-record-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(evidence_id, sizeof(evidence_id), "dde-record-evidence-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(evidence_id) ||
            !format_unsigned(pid, sizeof(pid), record->process_id) ||
            !format_unsigned(tid, sizeof(tid), record->thread_id) ||
            !format_unsigned(instance, sizeof(instance), record->dde_instance_id) ||
            !format_unsigned(transaction_type, sizeof(transaction_type), record->transaction_type) ||
            !format_unsigned(format, sizeof(format), record->format) ||
            !format_unsigned(data_size, sizeof(data_size), record->data_size) ||
            !wide_to_utf8(record->item, item, sizeof(item)) ||
            !wide_to_utf8(record->service, service, sizeof(service)) ||
            !wide_to_utf8(record->topic, topic, sizeof(topic)) ||
            !format_unsigned(result, sizeof(result), record->result))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[identity_count].key = "process_id";
        identity[identity_count++].value = pid;
        identity[identity_count].key = "thread_id";
        identity[identity_count++].value = tid;
        identity[identity_count].key = "dde_instance_id";
        identity[identity_count++].value = instance;
        if (record->conversation_id != 0ULL) {
            if (!format_unsigned(conversation, sizeof(conversation), record->conversation_id))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "conversation_id";
            identity[identity_count++].value = conversation;
        }
        if (record->conversation_correlation_id != 0ULL) {
            if (!format_unsigned(conversation_correlation, sizeof(conversation_correlation),
                record->conversation_correlation_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "conversation_correlation_id";
            identity[identity_count++].value = conversation_correlation;
        }
        if (record->transaction_instance_id != 0ULL) {
            if (!format_unsigned(transaction, sizeof(transaction), record->transaction_instance_id))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "transaction_instance_id";
            identity[identity_count++].value = transaction;
        }
        if (record->transaction_correlation_id != 0ULL) {
            if (!format_unsigned(correlation, sizeof(correlation), record->transaction_correlation_id))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "transaction_correlation_id";
            identity[identity_count++].value = correlation;
        }
        if (record->dde_transaction_id != 0U) {
            if (!format_unsigned(transaction_id, sizeof(transaction_id), record->dde_transaction_id))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "dde_transaction_id";
            identity[identity_count++].value = transaction_id;
        }
        attributes[attribute_count].key = "item";
        attributes[attribute_count++].value = item;
        attributes[attribute_count].key = "service";
        attributes[attribute_count++].value = service;
        attributes[attribute_count].key = "topic";
        attributes[attribute_count++].value = topic;
        attributes[attribute_count].key = "result";
        attributes[attribute_count++].value = result;
        attributes[attribute_count].key = "transaction_type";
        attributes[attribute_count++].value = transaction_type;
        attributes[attribute_count].key = "format";
        attributes[attribute_count++].value = format;
        attributes[attribute_count].key = "data_size";
        attributes[attribute_count++].value = data_size;
        attributes[attribute_count].key = "role";
        attributes[attribute_count++].value = record->role == COMTRACE_DDE_ROLE_CLIENT ? "client" :
            (record->role == COMTRACE_DDE_ROLE_SERVER ? "server" : "unknown");
        attributes[attribute_count].key = "asynchronous";
        attributes[attribute_count++].value = record->asynchronous ? "true" : "false";
        attributes[attribute_count].key = "succeeded";
        attributes[attribute_count++].value = record->succeeded ? "true" : "false";
        if (record->has_start) {
            if (!format_unsigned(start, sizeof(start), record->start_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "start_timestamp";
            attributes[attribute_count++].value = start;
        }
        if (record->has_completion) {
            if (!format_unsigned(completion, sizeof(completion), record->completion_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "completion_timestamp";
            attributes[attribute_count++].value = completion;
        }
        if (record->has_callback) {
            if (!format_unsigned(callback, sizeof(callback), record->callback_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "callback_timestamp";
            attributes[attribute_count++].value = callback;
        }
        attributes[attribute_count].key = "invalid_duration_order";
        attributes[attribute_count++].value = record->invalid_duration_order ? "true" : "false";
        attributes[attribute_count].key = "metadata_mismatch";
        attributes[attribute_count++].value = record->metadata_mismatch ? "true" : "false";
        if (record->has_opened) {
            if (!format_unsigned(opened, sizeof(opened), record->opened_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "opened_timestamp";
            attributes[attribute_count++].value = opened;
        }
        if (record->has_closed) {
            if (!format_unsigned(closed, sizeof(closed), record->closed_timestamp) ||
                !format_unsigned(close_result, sizeof(close_result), record->close_result))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "closed_timestamp";
            attributes[attribute_count++].value = closed;
            attributes[attribute_count].key = "close_result";
            attributes[attribute_count++].value = close_result;
        }
        if (record->has_duration) {
            if (!format_unsigned(duration, sizeof(duration), record->duration_ticks))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "duration_ticks";
            attributes[attribute_count++].value = duration;
        }
        reference.source_id = source_id;
        memset(&reference_details, 0, sizeof(reference_details));
        reference_details.has_record_index = 1;
        reference_details.record_index = (unsigned long long)index;
        reference_details.has_timestamp = record->has_start || record->has_opened ||
            record->has_completion || record->has_callback;
        if (reference_details.has_timestamp) {
            ULONGLONG timestamp = record->has_start ? record->start_timestamp :
                (record->has_opened ? record->opened_timestamp :
                 (record->has_completion ? record->completion_timestamp : record->callback_timestamp));
            if (timestamp > (ULONGLONG)LLONG_MAX) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            reference_details.timestamp_value = (long long)timestamp;
            reference_details.timestamp_clock_domain = timestamp_clock_domain != NULL && timestamp_clock_domain[0] != '\0' ? timestamp_clock_domain : "unknown";
        }
        reference_details.raw_value = item;
        evidence_details.observed_value = item;
        evidence_details.decoder_name = "ComTrace.DdeTimeline";
        evidence_details.decoder_version = "1";
        evidence_details.notes = record->metadata_mismatch ? "DDE metadata mismatch" : "DDE timeline record";
        evidence.evidence_id = evidence_id;
        evidence.kind = "decoded_field";
        evidence.source_references = &reference;
        evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence_full(
            document, &evidence, &reference_details, &evidence_details);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        evidence_ids[0] = evidence_id;
        entity.entity_id = entity_id;
        entity.type = type;
        entity.evidence_ids = evidence_ids;
        entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &entity, identity, identity_count, attributes, attribute_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }

    for (index = 0U; index < timeline->exchange_count; ++index) {
        const COMTRACE_DDE_EXCHANGE *exchange = &timeline->exchanges[index];
        char relationship_id[64], source_entity_id[64], target_entity_id[64], evidence_id[80], correlation[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT attributes[1];
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_RELATIONSHIP_INPUT relationship;
        int a, b, c, d;
        COMTRACE_ANALYSIS_STATUS status;
        if (exchange->client_record_index >= timeline->record_count ||
            exchange->server_record_index >= timeline->record_count ||
            exchange->client_record_index == exchange->server_record_index ||
            !format_unsigned(correlation, sizeof(correlation), exchange->transaction_correlation_id))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        a = snprintf(relationship_id, sizeof(relationship_id), "dde-exchange-%zu", index);
        b = snprintf(source_entity_id, sizeof(source_entity_id), "dde-record-%zu", exchange->client_record_index);
        c = snprintf(target_entity_id, sizeof(target_entity_id), "dde-record-%zu", exchange->server_record_index);
        d = snprintf(evidence_id, sizeof(evidence_id), "dde-record-evidence-%zu", exchange->client_record_index);
        if (a < 0 || (size_t)a >= sizeof(relationship_id) || b < 0 ||
            (size_t)b >= sizeof(source_entity_id) || c < 0 ||
            (size_t)c >= sizeof(target_entity_id) || d < 0 ||
            (size_t)d >= sizeof(evidence_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        evidence_ids[0] = evidence_id;
        relationship.relationship_id = relationship_id;
        relationship.source_entity_id = source_entity_id;
        relationship.target_entity_id = target_entity_id;
        relationship.type = "dde_transaction_exchanges_with";
        relationship.state = "inferred";
        relationship.confidence = "unknown";
        relationship.evidence_ids = evidence_ids;
        relationship.evidence_count = 1U;
        attributes[0].key = "transaction_correlation_id";
        attributes[0].value = correlation;
        relationship.attributes = attributes;
        relationship.attribute_count = 1U;
        status = comtrace_analysis_document_add_relationship(document, &relationship);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}

static COMTRACE_ANALYSIS_STATUS add_adapter_guid_entity(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *entity_id,
    const char *type,
    const char *identity_key,
    const GUID *guid,
    const char *evidence_id)
{
    char guid_text[40];
    COMTRACE_ANALYSIS_PROPERTY_INPUT identity[1];
    COMTRACE_ANALYSIS_ENTITY_INPUT entity;
    const char *evidence_ids[1];
    if (!format_guid(guid_text, sizeof(guid_text), guid)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    identity[0].key = identity_key;
    identity[0].value = guid_text;
    evidence_ids[0] = evidence_id;
    entity.entity_id = entity_id;
    entity.type = type;
    entity.evidence_ids = evidence_ids;
    entity.evidence_count = 1U;
    return comtrace_analysis_document_add_entity_full(document, &entity, identity, 1U, NULL, 0U);
}

static COMTRACE_ANALYSIS_STATUS add_adapter_relationship(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *relationship_id,
    const char *source_entity_id,
    const char *target_entity_id,
    const char *type,
    const char *evidence_id)
{
    COMTRACE_ANALYSIS_RELATIONSHIP_INPUT relationship;
    const char *evidence_ids[1];
    evidence_ids[0] = evidence_id;
    relationship.relationship_id = relationship_id;
    relationship.source_entity_id = source_entity_id;
    relationship.target_entity_id = target_entity_id;
    relationship.type = type;
    relationship.state = "observed";
    relationship.confidence = "high";
    relationship.evidence_ids = evidence_ids;
    relationship.evidence_count = 1U;
    relationship.attributes = NULL;
    relationship.attribute_count = 0U;
    return comtrace_analysis_document_add_relationship(document, &relationship);
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_lifetime_analysis(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_COM_LIFETIME_ANALYSIS *analysis,
    const char *source_id,
    const char *timestamp_clock_domain)
{
    size_t index;
    if (document == NULL || analysis == NULL || source_id == NULL || source_id[0] == '\0' ||
        (analysis->record_count != 0U && analysis->records == NULL))
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    for (index = 0U; index < analysis->record_count; ++index) {
        const COMTRACE_LIFETIME_RECORD *record = &analysis->records[index];
        char object_id[64], evidence_id[80], process_id[32], object_instance[32], generation[32];
        char instrumentation_id[40], created[32], destroyed[32], initial_refs[32], last_refs[32];
        char create_count[32], add_ref_count[32], release_count[32], destroy_count[32];
        char release_zero_count[32], observation_count[32], first_seen[32], last_seen[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[4], attributes[12];
        size_t identity_count = 0U, attribute_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT reference_details;
        COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT evidence_details;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
        COMTRACE_ANALYSIS_ENTITY_INPUT object;
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_STATUS status;
        int count;

        if ((record->interface_id_count != 0U && record->interface_ids == NULL) ||
            (record->native_identity_count != 0U && record->native_identities == NULL) ||
            (record->activity_id_count != 0U && record->activity_ids == NULL))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(object_id, sizeof(object_id), "lifetime-object-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(object_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(evidence_id, sizeof(evidence_id), "lifetime-evidence-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(evidence_id) ||
            !format_unsigned(process_id, sizeof(process_id), record->process_id) ||
            !format_unsigned(object_instance, sizeof(object_instance), record->object_instance_id))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[identity_count].key = "process_id";
        identity[identity_count++].value = process_id;
        identity[identity_count].key = "object_instance_id";
        identity[identity_count++].value = object_instance;
        if (record->has_process_generation) {
            if (!format_unsigned(generation, sizeof(generation), record->process_generation)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "process_generation";
            identity[identity_count++].value = generation;
        }
        if (record->has_instrumentation_id) {
            if (!format_guid(instrumentation_id, sizeof(instrumentation_id), &record->instrumentation_id))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[identity_count].key = "instrumentation_id";
            identity[identity_count++].value = instrumentation_id;
        }

        if (record->has_created) {
            if (!format_unsigned(created, sizeof(created), record->created_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "created_timestamp";
            attributes[attribute_count++].value = created;
        }
        if (record->has_destroyed) {
            if (!format_unsigned(destroyed, sizeof(destroyed), record->destroyed_timestamp)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "destroyed_timestamp";
            attributes[attribute_count++].value = destroyed;
        }
        if (record->has_initial_reference_count) {
            if (!format_unsigned(initial_refs, sizeof(initial_refs), record->initial_reference_count)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "initial_reference_count";
            attributes[attribute_count++].value = initial_refs;
        }
        if (record->has_last_reference_count_result) {
            if (!format_unsigned(last_refs, sizeof(last_refs), record->last_reference_count_result)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[attribute_count].key = "last_reference_count_result";
            attributes[attribute_count++].value = last_refs;
        }
        if (!format_unsigned(create_count, sizeof(create_count), record->create_events) ||
            !format_unsigned(add_ref_count, sizeof(add_ref_count), record->add_ref_events) ||
            !format_unsigned(release_count, sizeof(release_count), record->release_events) ||
            !format_unsigned(destroy_count, sizeof(destroy_count), record->destroy_events) ||
            !format_unsigned(release_zero_count, sizeof(release_zero_count), record->release_zero_results) ||
            !format_unsigned(observation_count, sizeof(observation_count), record->observation_count) ||
            !format_unsigned(first_seen, sizeof(first_seen), record->first_seen_timestamp) ||
            !format_unsigned(last_seen, sizeof(last_seen), record->last_seen_timestamp))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        attributes[attribute_count].key = "create_events";
        attributes[attribute_count++].value = create_count;
        attributes[attribute_count].key = "add_ref_events";
        attributes[attribute_count++].value = add_ref_count;
        attributes[attribute_count].key = "release_events";
        attributes[attribute_count++].value = release_count;
        attributes[attribute_count].key = "destroy_events";
        attributes[attribute_count++].value = destroy_count;
        attributes[attribute_count].key = "release_zero_results";
        attributes[attribute_count++].value = release_zero_count;
        attributes[attribute_count].key = "observation_count";
        attributes[attribute_count++].value = observation_count;
        attributes[attribute_count].key = "first_seen_timestamp";
        attributes[attribute_count++].value = first_seen;
        attributes[attribute_count].key = "last_seen_timestamp";
        attributes[attribute_count++].value = last_seen;

        reference.source_id = source_id;
        memset(&reference_details, 0, sizeof(reference_details));
        reference_details.has_record_index = 1;
        reference_details.record_index = (unsigned long long)index;
        if (record->observation_count != 0ULL && record->first_seen_timestamp <= (ULONGLONG)LLONG_MAX) {
            reference_details.has_timestamp = 1;
            reference_details.timestamp_value = (long long)record->first_seen_timestamp;
            reference_details.timestamp_clock_domain = timestamp_clock_domain != NULL && timestamp_clock_domain[0] != '\0' ? timestamp_clock_domain : "unknown";
        }
        evidence_details.observed_value = "COM lifetime observation";
        evidence_details.decoder_name = "ComTrace.LifetimeAnalysis";
        evidence_details.decoder_version = "1";
        evidence_details.notes = "Aggregated COM object lifetime record";
        evidence.evidence_id = evidence_id;
        evidence.kind = "instrumentation_observation";
        evidence.source_references = &reference;
        evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence_full(
            document, &evidence, &reference_details, &evidence_details);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

        evidence_ids[0] = evidence_id;
        object.entity_id = object_id;
        object.type = "com_object";
        object.evidence_ids = evidence_ids;
        object.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &object, identity, identity_count, attributes, attribute_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

        if (record->has_class_id) {
            char related_id[80], relationship_id[96];
            int a = snprintf(related_id, sizeof(related_id), "lifetime-clsid-%zu", index);
            int b = snprintf(relationship_id, sizeof(relationship_id), "lifetime-clsid-edge-%zu", index);
            if (a < 0 || (size_t)a >= sizeof(related_id) || b < 0 ||
                (size_t)b >= sizeof(relationship_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            status = add_adapter_guid_entity(document, related_id, "clsid", "clsid",
                &record->class_id, evidence_id);
            if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
            status = add_adapter_relationship(document, relationship_id, object_id,
                related_id, "lifetime_object_has_clsid", evidence_id);
            if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        }

        for (size_t item = 0U; item < record->interface_id_count; ++item) {
            char related_id[80], relationship_id[96];
            int a = snprintf(related_id, sizeof(related_id), "lifetime-iid-%zu-%zu", index, item);
            int b = snprintf(relationship_id, sizeof(relationship_id), "lifetime-iid-edge-%zu-%zu", index, item);
            if (a < 0 || (size_t)a >= sizeof(related_id) || b < 0 ||
                (size_t)b >= sizeof(relationship_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            status = add_adapter_guid_entity(document, related_id, "iid", "iid",
                &record->interface_ids[item].interface_id, evidence_id);
            if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
            status = add_adapter_relationship(document, relationship_id, object_id,
                related_id, "lifetime_object_exposes_iid", evidence_id);
            if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        }
        if (record->has_interface_id) {
            int found = 0;
            for (size_t item = 0U; item < record->interface_id_count; ++item) {
                if (memcmp(&record->interface_ids[item].interface_id, &record->interface_id, sizeof(GUID)) == 0)
                    found = 1;
            }
            if (!found) {
                char related_id[80], relationship_id[96];
                int a = snprintf(related_id, sizeof(related_id), "lifetime-iid-%zu-primary", index);
                int b = snprintf(relationship_id, sizeof(relationship_id), "lifetime-iid-edge-%zu-primary", index);
                if (a < 0 || (size_t)a >= sizeof(related_id) || b < 0 ||
                    (size_t)b >= sizeof(relationship_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                status = add_adapter_guid_entity(document, related_id, "iid", "iid",
                    &record->interface_id, evidence_id);
                if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
                status = add_adapter_relationship(document, relationship_id, object_id,
                    related_id, "lifetime_object_exposes_iid", evidence_id);
                if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
            }
        }

        for (size_t item = 0U; item < record->native_identity_count; ++item) {
            const COMTRACE_LIFETIME_NATIVE_IDENTITY *native = &record->native_identities[item];
            if (native->has_native_ipid) {
                char related_id[80], relationship_id[96];
                int a = snprintf(related_id, sizeof(related_id), "lifetime-ipid-%zu-%zu", index, item);
                int b = snprintf(relationship_id, sizeof(relationship_id), "lifetime-ipid-edge-%zu-%zu", index, item);
                if (a < 0 || (size_t)a >= sizeof(related_id) || b < 0 ||
                    (size_t)b >= sizeof(relationship_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                status = add_adapter_guid_entity(document, related_id, "ipid", "ipid",
                    &native->native_ipid, evidence_id);
                if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
                status = add_adapter_relationship(document, relationship_id, object_id,
                    related_id, "object_has_ipid", evidence_id);
                if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
            }
            if (native->has_interface_id) {
                char related_id[80], relationship_id[96];
                int a = snprintf(related_id, sizeof(related_id), "lifetime-native-iid-%zu-%zu", index, item);
                int b = snprintf(relationship_id, sizeof(relationship_id), "lifetime-native-iid-edge-%zu-%zu", index, item);
                if (a < 0 || (size_t)a >= sizeof(related_id) || b < 0 ||
                    (size_t)b >= sizeof(relationship_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                status = add_adapter_guid_entity(document, related_id, "iid", "iid",
                    &native->interface_id, evidence_id);
                if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
                status = add_adapter_relationship(document, relationship_id, object_id,
                    related_id, "lifetime_object_exposes_iid", evidence_id);
                if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
            }
        }

        for (size_t item = 0U; item < record->activity_id_count; ++item) {
            const COMTRACE_LIFETIME_ACTIVITY_ID *activity = &record->activity_ids[item];
            if (activity->has_activity_id) {
                char related_id[80], relationship_id[96];
                int a = snprintf(related_id, sizeof(related_id), "lifetime-activity-%zu-%zu", index, item);
                int b = snprintf(relationship_id, sizeof(relationship_id), "lifetime-activity-edge-%zu-%zu", index, item);
                if (a < 0 || (size_t)a >= sizeof(related_id) || b < 0 ||
                    (size_t)b >= sizeof(relationship_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
                status = add_adapter_guid_entity(document, related_id, "activity", "activity_id",
                    &activity->activity_id, evidence_id);
                if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
                status = add_adapter_relationship(document, relationship_id, object_id,
                    related_id, "lifetime_object_has_activity", evidence_id);
                if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
            }
        }

        if (record->has_native_object_id) {
            char related_id[80], relationship_id[96], native_id[32];
            COMTRACE_ANALYSIS_PROPERTY_INPUT native_identity[1];
            COMTRACE_ANALYSIS_ENTITY_INPUT native_object;
            int a = snprintf(related_id, sizeof(related_id), "lifetime-native-object-%zu", index);
            int b = snprintf(relationship_id, sizeof(relationship_id), "lifetime-native-object-edge-%zu", index);
            if (a < 0 || (size_t)a >= sizeof(related_id) || b < 0 ||
                (size_t)b >= sizeof(relationship_id) ||
                !format_unsigned(native_id, sizeof(native_id), record->native_object_id))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            native_identity[0].key = "native_object_id";
            native_identity[0].value = native_id;
            native_object.entity_id = related_id;
            native_object.type = "com_object";
            native_object.evidence_ids = evidence_ids;
            native_object.evidence_count = 1U;
            status = comtrace_analysis_document_add_entity_full(
                document, &native_object, native_identity, 1U, NULL, 0U);
            if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
            status = add_adapter_relationship(document, relationship_id, object_id,
                related_id, "lifetime_object_maps_to_native_object", evidence_id);
            if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        }
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}

static int wide_to_utf8_bounded(
    const wchar_t *input,
    size_t input_capacity,
    char *output,
    size_t output_capacity)
{
    size_t length = 0U;
    int converted;
    if (input == NULL || output == NULL || output_capacity == 0U ||
        output_capacity > (size_t)INT_MAX) return 0;
    while (length < input_capacity && input[length] != L'\0') ++length;
    if (length == input_capacity || length > (size_t)INT_MAX) return 0;
    if (length == 0U) {
        output[0] = '\0';
        return 1;
    }
    converted = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input, (int)length,
        output, (int)(output_capacity - 1U), NULL, NULL);
    if (converted <= 0) return 0;
    output[converted] = '\0';
    return 1;
}


COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_rpc_endpoint_catalog(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_RPC_ENDPOINT_CATALOG *catalog,
    const char *source_id,
    unsigned long long timestamp_frequency,
    const char *timestamp_clock_domain)
{
    size_t index;
    if (document == NULL || catalog == NULL || source_id == NULL || source_id[0] == '\0' ||
        (catalog->record_count != 0U && catalog->records == NULL) ||
        timestamp_frequency > (unsigned long long)LLONG_MAX) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    for (index = 0U; index < catalog->record_count; ++index) {
        const COMTRACE_RPC_ENDPOINT_RECORD *record = &catalog->records[index];
        char entity_id[80], evidence_id[96], interface_uuid[40];
        char protocol[256], endpoint[512], location[16];
        char process_id[32], observation_count[32];
        char register_timestamp[32] = "unknown", unregister_timestamp[32] = "unknown";
        char active[8], has_registration[8], has_unregistration[8];
        char observed[1024], raw_value[180];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[1], attributes[8];
        size_t attribute_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT reference_details;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
        COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT evidence_details;
        COMTRACE_ANALYSIS_ENTITY_INPUT entity;
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_STATUS status;
        ULONGLONG observed_timestamp = 0ULL;
        int has_timestamp = 0;
        int count;

        if (!wide_to_utf8_bounded(record->protocol, _countof(record->protocol),
                protocol, sizeof(protocol)) ||
            !wide_to_utf8_bounded(record->endpoint, _countof(record->endpoint),
                endpoint, sizeof(endpoint)) ||
            !format_guid(interface_uuid, sizeof(interface_uuid), &record->interface_uuid) ||
            (record->has_registration && record->register_timestamp > (ULONGLONG)LLONG_MAX) ||
            (record->has_unregistration && record->unregister_timestamp > (ULONGLONG)LLONG_MAX)) {
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }

        count = snprintf(entity_id, sizeof(entity_id), "rpc-endpoint-%lu-%zu",
            (unsigned long)record->event_process_id, index);
        if (count < 0 || (size_t)count >= sizeof(entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(evidence_id, sizeof(evidence_id), "rpc-endpoint-observation-%lu-%zu",
            (unsigned long)record->event_process_id, index);
        if (count < 0 || (size_t)count >= sizeof(evidence_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        if (!format_unsigned(process_id, sizeof(process_id), record->event_process_id) ||
            !format_unsigned(observation_count, sizeof(observation_count), record->observation_count))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

        switch (record->location) {
        case COMTRACE_RPC_ENDPOINT_LOCATION_LOCAL: strcpy_s(location, sizeof(location), "local"); break;
        case COMTRACE_RPC_ENDPOINT_LOCATION_NETWORK: strcpy_s(location, sizeof(location), "network"); break;
        default: strcpy_s(location, sizeof(location), "unknown"); break;
        }
        strcpy_s(active, sizeof(active), record->is_active ? "true" : "false");
        strcpy_s(has_registration, sizeof(has_registration), record->has_registration ? "true" : "false");
        strcpy_s(has_unregistration, sizeof(has_unregistration), record->has_unregistration ? "true" : "false");

        if (record->has_registration) {
            observed_timestamp = record->register_timestamp;
            has_timestamp = 1;
        } else if (record->has_unregistration) {
            observed_timestamp = record->unregister_timestamp;
            has_timestamp = 1;
        }
        if ((record->has_registration && !format_unsigned(register_timestamp, sizeof(register_timestamp), record->register_timestamp)) ||
            (record->has_unregistration && !format_unsigned(unregister_timestamp, sizeof(unregister_timestamp), record->unregister_timestamp)))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(observed, sizeof(observed),
            "process_id=%s;interface_uuid=%s;protocol=%s;endpoint=%s;location=%s;active=%s;observations=%s",
            process_id, interface_uuid, protocol, endpoint, location, active, observation_count);
        if (count < 0 || (size_t)count >= sizeof(observed)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(raw_value, sizeof(raw_value),
            "registered=%s;unregistered=%s;register_timestamp=%s;unregister_timestamp=%s",
            has_registration, has_unregistration, register_timestamp, unregister_timestamp);
        if (count < 0 || (size_t)count >= sizeof(raw_value)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

        memset(&reference, 0, sizeof(reference));
        reference.source_id = source_id;
        memset(&reference_details, 0, sizeof(reference_details));
        reference_details.provider_id = NULL;
        if (has_timestamp) {
            reference_details.has_timestamp = 1;
            reference_details.timestamp_value = (long long)observed_timestamp;
            reference_details.timestamp_clock_domain = timestamp_clock_domain != NULL && timestamp_clock_domain[0] != '\0' ? timestamp_clock_domain : "unknown";
            if (timestamp_frequency != 0ULL) {
                reference_details.has_timestamp_frequency = 1;
                reference_details.timestamp_frequency = (long long)timestamp_frequency;
            }
        }
        reference_details.raw_value = raw_value;

        memset(&evidence, 0, sizeof(evidence));
        evidence.evidence_id = evidence_id;
        evidence.kind = "decoded_field";
        evidence.source_references = &reference;
        evidence.source_reference_count = 1U;
        memset(&evidence_details, 0, sizeof(evidence_details));
        evidence_details.observed_value = observed;
        evidence_details.decoder_name = "comtrace.rpc.endpoint-catalog";
        evidence_details.decoder_version = "1";
        evidence_details.notes = "RPC endpoint registration catalog record";

        status = comtrace_analysis_document_add_evidence_full(
            document, &evidence, &reference_details, &evidence_details);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

        identity[0].key = "interface_uuid";
        identity[0].value = interface_uuid;
        attributes[attribute_count++] = (COMTRACE_ANALYSIS_PROPERTY_INPUT){ "process_id", process_id };
        attributes[attribute_count++] = (COMTRACE_ANALYSIS_PROPERTY_INPUT){ "protocol", protocol };
        attributes[attribute_count++] = (COMTRACE_ANALYSIS_PROPERTY_INPUT){ "endpoint", endpoint };
        attributes[attribute_count++] = (COMTRACE_ANALYSIS_PROPERTY_INPUT){ "location", location };
        attributes[attribute_count++] = (COMTRACE_ANALYSIS_PROPERTY_INPUT){ "is_active", active };
        attributes[attribute_count++] = (COMTRACE_ANALYSIS_PROPERTY_INPUT){ "has_registration", has_registration };
        attributes[attribute_count++] = (COMTRACE_ANALYSIS_PROPERTY_INPUT){ "has_unregistration", has_unregistration };
        attributes[attribute_count++] = (COMTRACE_ANALYSIS_PROPERTY_INPUT){ "observation_count", observation_count };
        evidence_ids[0] = evidence_id;
        entity.entity_id = entity_id;
        entity.type = "rpc_interface";
        entity.evidence_ids = evidence_ids;
        entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &entity, identity, 1U, attributes, attribute_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_registry_catalog(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_COM_REGISTRY_CATALOG *catalog,
    const char *source_id)
{
    size_t index;
    if (document == NULL || catalog == NULL || source_id == NULL || source_id[0] == '\0' ||
        (catalog->count != 0U && catalog->entries == NULL))
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    for (index = 0U; index < catalog->count; ++index) {
        const COMTRACE_COM_REGISTRY_ENTRY *entry = &catalog->entries[index];
        const char *entity_type;
        const char *identity_key;
        char entity_id[80], evidence_id[80], guid[40], observed[1024];
        char hive[16], view[16], present_fields[32], expandable_fields[32], truncated_fields[32];
        char wide_values[32][1024];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[1], attributes[36];
        size_t attribute_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
        COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT evidence_details;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
        COMTRACE_ANALYSIS_ENTITY_INPUT entity;
        const char *evidence_ids[1];
        COMTRACE_ANALYSIS_STATUS status;
        int count;

        if (entry->kind == COMTRACE_COM_REGISTRY_CLSID) {
            entity_type = "clsid";
            identity_key = "clsid";
        } else if (entry->kind == COMTRACE_COM_REGISTRY_IID) {
            entity_type = "iid";
            identity_key = "iid";
        } else {
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
        count = snprintf(entity_id, sizeof(entity_id), "registry-%s-%zu", entity_type, index);
        if (count < 0 || (size_t)count >= sizeof(entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        count = snprintf(evidence_id, sizeof(evidence_id), "registry-evidence-%zu", index);
        if (count < 0 || (size_t)count >= sizeof(evidence_id) ||
            !format_guid(guid, sizeof(guid), &entry->identifier))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

        identity[0].key = identity_key;
        identity[0].value = guid;
        if (entry->hive == COMTRACE_COM_REGISTRY_HKCU) (void)snprintf(hive, sizeof(hive), "%s", "HKCU");
        else if (entry->hive == COMTRACE_COM_REGISTRY_HKLM) (void)snprintf(hive, sizeof(hive), "%s", "HKLM");
        else return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        if (entry->registry_view == COMTRACE_COM_REGISTRY_VIEW_32) (void)snprintf(view, sizeof(view), "%s", "32");
        else if (entry->registry_view == COMTRACE_COM_REGISTRY_VIEW_64) (void)snprintf(view, sizeof(view), "%s", "64");
        else if (entry->registry_view == COMTRACE_COM_REGISTRY_VIEW_BOTH) (void)snprintf(view, sizeof(view), "%s", "both");
        else return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        if (!format_unsigned(present_fields, sizeof(present_fields), entry->present_fields) ||
            !format_unsigned(expandable_fields, sizeof(expandable_fields), entry->expandable_fields) ||
            !format_unsigned(truncated_fields, sizeof(truncated_fields), entry->truncated_fields))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        attributes[attribute_count].key = "hive";
        attributes[attribute_count++].value = hive;
        attributes[attribute_count].key = "registry_view";
        attributes[attribute_count++].value = view;
        attributes[attribute_count].key = "present_fields";
        attributes[attribute_count++].value = present_fields;
        attributes[attribute_count].key = "expandable_fields";
        attributes[attribute_count++].value = expandable_fields;
        attributes[attribute_count].key = "truncated_fields";
        attributes[attribute_count++].value = truncated_fields;

#define ADD_REGISTRY_WIDE(field) \
        do { \
            if (entry->field[0] != L'\0') { \
                size_t value_index = attribute_count - 5U; \
                if (attribute_count >= 36U || value_index >= 32U || \
                    !wide_to_utf8_bounded(entry->field, sizeof(entry->field) / sizeof(entry->field[0]), \
                        wide_values[value_index], sizeof(wide_values[0]))) \
                    return COMTRACE_ANALYSIS_INVALID_ARGUMENT; \
                attributes[attribute_count].key = #field; \
                attributes[attribute_count].value = wide_values[value_index]; \
                ++attribute_count; \
            } \
        } while (0)

        ADD_REGISTRY_WIDE(key_name);
        ADD_REGISTRY_WIDE(display_name);
        ADD_REGISTRY_WIDE(prog_id);
        ADD_REGISTRY_WIDE(version_independent_prog_id);
        ADD_REGISTRY_WIDE(app_id);
        ADD_REGISTRY_WIDE(inproc_server32);
        ADD_REGISTRY_WIDE(inproc_server);
        ADD_REGISTRY_WIDE(inproc_handler32);
        ADD_REGISTRY_WIDE(inproc_handler);
        ADD_REGISTRY_WIDE(local_server32);
        ADD_REGISTRY_WIDE(server_executable);
        ADD_REGISTRY_WIDE(local_service);
        ADD_REGISTRY_WIDE(treat_as);
        ADD_REGISTRY_WIDE(auto_treat_as);
        ADD_REGISTRY_WIDE(threading_model);
        ADD_REGISTRY_WIDE(type_lib);
        ADD_REGISTRY_WIDE(type_lib_version);
        ADD_REGISTRY_WIDE(proxy_stub_clsid32);
        ADD_REGISTRY_WIDE(proxy_stub_clsid);
        ADD_REGISTRY_WIDE(num_methods);
        ADD_REGISTRY_WIDE(base_interface);
        ADD_REGISTRY_WIDE(app_id_display_name);
        ADD_REGISTRY_WIDE(app_id_local_service);
        ADD_REGISTRY_WIDE(app_id_dll_surrogate);
        ADD_REGISTRY_WIDE(app_id_dll_surrogate_executable);
        ADD_REGISTRY_WIDE(app_id_run_as);
        ADD_REGISTRY_WIDE(app_id_remote_server_name);
        ADD_REGISTRY_WIDE(app_id_source_hive);
        ADD_REGISTRY_WIDE(app_id_source_path);
        ADD_REGISTRY_WIDE(source_path);
#undef ADD_REGISTRY_WIDE

        if (entry->display_name[0] != L'\0') {
            if (!wide_to_utf8_bounded(entry->display_name,
                sizeof(entry->display_name) / sizeof(entry->display_name[0]),
                observed, sizeof(observed))) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        } else if (entry->key_name[0] != L'\0') {
            if (!wide_to_utf8_bounded(entry->key_name,
                sizeof(entry->key_name) / sizeof(entry->key_name[0]),
                observed, sizeof(observed))) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        } else {
            observed[0] = '\0';
        }

        reference.source_id = source_id;
        evidence_details.observed_value = observed;
        evidence_details.decoder_name = "ComTrace.RegistryCatalog";
        evidence_details.decoder_version = "1";
        evidence_details.notes = entry->truncated_fields != 0U ?
            "Static registry metadata contains truncated values" :
            "Static COM registry metadata";
        evidence.evidence_id = evidence_id;
        evidence.kind = "static_metadata";
        evidence.source_references = &reference;
        evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence_full(
            document, &evidence, NULL, &evidence_details);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        evidence_ids[0] = evidence_id;
        entity.entity_id = entity_id;
        entity.type = entity_type;
        entity.evidence_ids = evidence_ids;
        entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &entity, identity, 1U, attributes, attribute_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}


static COMTRACE_ANALYSIS_STATUS add_pe_child_entity(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *image_id,
    const char *entity_id,
    const char *evidence_id,
    const char *relationship_id,
    const char *entity_type,
    const char *relationship_type,
    const char *source_id,
    const char *observed_value,
    const char *notes,
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *identity,
    size_t identity_count,
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *attributes,
    size_t attribute_count)
{
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
    COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT details;
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
    COMTRACE_ANALYSIS_ENTITY_INPUT entity;
    COMTRACE_ANALYSIS_RELATIONSHIP_INPUT relationship;
    const char *evidence_ids[1];
    COMTRACE_ANALYSIS_STATUS status;

    reference.source_id = source_id;
    details.observed_value = observed_value;
    details.decoder_name = "ComTrace.PE";
    details.decoder_version = "1";
    details.notes = notes;
    evidence.evidence_id = evidence_id;
    evidence.kind = "static_metadata";
    evidence.source_references = &reference;
    evidence.source_reference_count = 1U;
    status = comtrace_analysis_document_add_evidence_full(
        document, &evidence, NULL, &details);
    if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

    evidence_ids[0] = evidence_id;
    entity.entity_id = entity_id;
    entity.type = entity_type;
    entity.evidence_ids = evidence_ids;
    entity.evidence_count = 1U;
    status = comtrace_analysis_document_add_entity_full(
        document, &entity, identity, identity_count, attributes, attribute_count);
    if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

    relationship.relationship_id = relationship_id;
    relationship.source_entity_id = image_id;
    relationship.target_entity_id = entity_id;
    relationship.type = relationship_type;
    relationship.state = "observed";
    relationship.confidence = "high";
    relationship.evidence_ids = evidence_ids;
    relationship.evidence_count = 1U;
    relationship.attributes = NULL;
    relationship.attribute_count = 0U;
    return comtrace_analysis_document_add_relationship(document, &relationship);
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_pe_image(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_PE_IMAGE *image,
    const char *module_name,
    const char *source_id)
{
    char image_id[80], image_evidence_id[96];
    char machine[32], image_base[32], entry_point[32], size_of_image[32];
    char size_of_headers[32], checksum[32], characteristics[32], timestamp[32];
    char section_count[32], import_count[32], export_count[32];
    char resource_count[32], tls_callback_count[32], debug_entry_count[32], load_config_size[32];
    COMTRACE_ANALYSIS_PROPERTY_INPUT image_identity[5], image_attributes[12];
    size_t identity_count = 0U, attribute_count = 0U;
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT reference;
    COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT evidence_details;
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
    COMTRACE_ANALYSIS_ENTITY_INPUT image_entity;
    const char *evidence_ids[1];
    size_t image_index;
    size_t index;
    int count;
    COMTRACE_ANALYSIS_STATUS status;

    if (document == NULL || image == NULL || module_name == NULL || module_name[0] == '\0' ||
        source_id == NULL || source_id[0] == '\0' ||
        (image->section_count_owned != 0U && image->sections == NULL) ||
        (image->import_count != 0U && image->imports == NULL) ||
        (image->export_count != 0U && image->exports == NULL) ||
        (image->resource_count != 0U && image->resources == NULL) ||
        (image->tls_callback_count != 0U && image->tls_callbacks == NULL) ||
        (image->debug_entry_count != 0U && image->debug_entries == NULL) ||
        image->architecture[0] == '\0')
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    image_index = document->entity_count;
    count = snprintf(image_id, sizeof(image_id), "pe-image-%zu", image_index);
    if (count < 0 || (size_t)count >= sizeof(image_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    count = snprintf(image_evidence_id, sizeof(image_evidence_id), "pe-image-evidence-%zu", image_index);
    if (count < 0 || (size_t)count >= sizeof(image_evidence_id) ||
        !format_unsigned(machine, sizeof(machine), image->machine) ||
        !format_unsigned(image_base, sizeof(image_base), image->image_base) ||
        !format_unsigned(entry_point, sizeof(entry_point), image->entry_point_rva) ||
        !format_unsigned(size_of_image, sizeof(size_of_image), image->size_of_image) ||
        !format_unsigned(size_of_headers, sizeof(size_of_headers), image->size_of_headers) ||
        !format_unsigned(checksum, sizeof(checksum), image->checksum) ||
        !format_unsigned(characteristics, sizeof(characteristics), image->characteristics) ||
        !format_unsigned(timestamp, sizeof(timestamp), image->timestamp) ||
        !format_unsigned(section_count, sizeof(section_count), image->section_count_owned) ||
        !format_unsigned(import_count, sizeof(import_count), image->import_count) ||
        !format_unsigned(export_count, sizeof(export_count), image->export_count) ||
        !format_unsigned(resource_count, sizeof(resource_count), image->resource_count) ||
        !format_unsigned(tls_callback_count, sizeof(tls_callback_count), image->tls_callback_count) ||
        !format_unsigned(debug_entry_count, sizeof(debug_entry_count), image->debug_entry_count) ||
        !format_unsigned(load_config_size, sizeof(load_config_size), image->has_load_config ? image->load_config.declared_size : 0U))
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    image_identity[identity_count].key = "module_name";
    image_identity[identity_count++].value = module_name;
    image_identity[identity_count].key = "architecture";
    image_identity[identity_count++].value = image->architecture;
    image_identity[identity_count].key = "machine";
    image_identity[identity_count++].value = machine;
    image_identity[identity_count].key = "image_base";
    image_identity[identity_count++].value = image_base;
    image_identity[identity_count].key = "entry_point_rva";
    image_identity[identity_count++].value = entry_point;

    image_attributes[attribute_count].key = "size_of_image";
    image_attributes[attribute_count++].value = size_of_image;
    image_attributes[attribute_count].key = "size_of_headers";
    image_attributes[attribute_count++].value = size_of_headers;
    image_attributes[attribute_count].key = "checksum";
    image_attributes[attribute_count++].value = checksum;
    image_attributes[attribute_count].key = "characteristics";
    image_attributes[attribute_count++].value = characteristics;
    image_attributes[attribute_count].key = "timestamp";
    image_attributes[attribute_count++].value = timestamp;
    image_attributes[attribute_count].key = "section_count";
    image_attributes[attribute_count++].value = section_count;
    image_attributes[attribute_count].key = "static_import_count";
    image_attributes[attribute_count++].value = import_count;
    image_attributes[attribute_count].key = "export_count";
    image_attributes[attribute_count++].value = export_count;
    image_attributes[attribute_count].key = "resource_count";
    image_attributes[attribute_count++].value = resource_count;
    image_attributes[attribute_count].key = "tls_callback_count";
    image_attributes[attribute_count++].value = tls_callback_count;
    image_attributes[attribute_count].key = "debug_entry_count";
    image_attributes[attribute_count++].value = debug_entry_count;
    image_attributes[attribute_count].key = "load_config_size";
    image_attributes[attribute_count++].value = load_config_size;

    reference.source_id = source_id;
    evidence_details.observed_value = module_name;
    evidence_details.decoder_name = "ComTrace.PE";
    evidence_details.decoder_version = "1";
    evidence_details.notes = "Static PE image metadata; this does not indicate runtime loading";
    evidence.evidence_id = image_evidence_id;
    evidence.kind = "static_metadata";
    evidence.source_references = &reference;
    evidence.source_reference_count = 1U;
    status = comtrace_analysis_document_add_evidence_full(
        document, &evidence, NULL, &evidence_details);
    if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

    evidence_ids[0] = image_evidence_id;
    image_entity.entity_id = image_id;
    image_entity.type = "binary_module";
    image_entity.evidence_ids = evidence_ids;
    image_entity.evidence_count = 1U;
    status = comtrace_analysis_document_add_entity_full(
        document, &image_entity, image_identity, identity_count,
        image_attributes, attribute_count);
    if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

    for (index = 0U; index < image->section_count_owned; ++index) {
        const COMTRACE_PE_SECTION *section = &image->sections[index];
        char section_entity_id[96], section_evidence_id[112], relationship_id[112];
        char virtual_address[32], raw_offset[32], virtual_size[32], raw_size[32], section_characteristics[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[3], attributes[3];
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT section_reference;
        COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT section_evidence_details;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT section_evidence;
        COMTRACE_ANALYSIS_ENTITY_INPUT section_entity;
        const char *section_evidence_ids[1];
        COMTRACE_ANALYSIS_RELATIONSHIP_INPUT section_relationship;
        int x, y, z;
        x = snprintf(section_entity_id, sizeof(section_entity_id), "pe-section-%zu-%zu", image_index, index);
        y = snprintf(section_evidence_id, sizeof(section_evidence_id), "pe-section-evidence-%zu-%zu", image_index, index);
        z = snprintf(relationship_id, sizeof(relationship_id), "pe-section-link-%zu-%zu", image_index, index);
        if (x < 0 || (size_t)x >= sizeof(section_entity_id) ||
            y < 0 || (size_t)y >= sizeof(section_evidence_id) ||
            z < 0 || (size_t)z >= sizeof(relationship_id) ||
            !format_unsigned(virtual_address, sizeof(virtual_address), section->virtual_address) ||
            !format_unsigned(raw_offset, sizeof(raw_offset), section->raw_offset) ||
            !format_unsigned(virtual_size, sizeof(virtual_size), section->virtual_size) ||
            !format_unsigned(raw_size, sizeof(raw_size), section->raw_size) ||
            !format_unsigned(section_characteristics, sizeof(section_characteristics), section->characteristics))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[0].key = "name";
        identity[0].value = section->name;
        identity[1].key = "virtual_address";
        identity[1].value = virtual_address;
        identity[2].key = "raw_offset";
        identity[2].value = raw_offset;
        attributes[0].key = "virtual_size";
        attributes[0].value = virtual_size;
        attributes[1].key = "raw_size";
        attributes[1].value = raw_size;
        attributes[2].key = "characteristics";
        attributes[2].value = section_characteristics;
        section_reference.source_id = source_id;
        section_evidence_details.observed_value = section->name;
        section_evidence_details.decoder_name = "ComTrace.PE";
        section_evidence_details.decoder_version = "1";
        section_evidence_details.notes = "Static PE section header metadata";
        section_evidence.evidence_id = section_evidence_id;
        section_evidence.kind = "static_metadata";
        section_evidence.source_references = &section_reference;
        section_evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence_full(
            document, &section_evidence, NULL, &section_evidence_details);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        section_evidence_ids[0] = section_evidence_id;
        section_entity.entity_id = section_entity_id;
        section_entity.type = "binary_section";
        section_entity.evidence_ids = section_evidence_ids;
        section_entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &section_entity, identity, 3U, attributes, 3U);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        section_relationship.relationship_id = relationship_id;
        section_relationship.source_entity_id = image_id;
        section_relationship.target_entity_id = section_entity_id;
        section_relationship.type = "binary_module_contains_section";
        section_relationship.state = "observed";
        section_relationship.confidence = "high";
        section_relationship.evidence_ids = section_evidence_ids;
        section_relationship.evidence_count = 1U;
        section_relationship.attributes = NULL;
        section_relationship.attribute_count = 0U;
        status = comtrace_analysis_document_add_relationship(document, &section_relationship);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }


    for (index = 0U; index < image->export_count; ++index) {
        const COMTRACE_PE_EXPORT *item = &image->exports[index];
        char export_entity_id[112], export_evidence_id[128], relationship_id[128];
        char ordinal[32], function_rva[32], observed[1024];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[3], attributes[2];
        size_t export_identity_count = 0U, export_attribute_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT export_reference;
        COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT export_evidence_details;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT export_evidence;
        COMTRACE_ANALYSIS_ENTITY_INPUT export_entity;
        const char *export_evidence_ids[1];
        COMTRACE_ANALYSIS_RELATIONSHIP_INPUT export_relationship;
        int x, y, z;

        x = snprintf(export_entity_id, sizeof(export_entity_id), "pe-export-%zu-%zu", image_index, index);
        y = snprintf(export_evidence_id, sizeof(export_evidence_id), "pe-export-evidence-%zu-%zu", image_index, index);
        z = snprintf(relationship_id, sizeof(relationship_id), "pe-export-link-%zu-%zu", image_index, index);
        if (x < 0 || (size_t)x >= sizeof(export_entity_id) ||
            y < 0 || (size_t)y >= sizeof(export_evidence_id) ||
            z < 0 || (size_t)z >= sizeof(relationship_id) ||
            !format_unsigned(ordinal, sizeof(ordinal), item->ordinal) ||
            !format_unsigned(function_rva, sizeof(function_rva), item->function_rva))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[export_identity_count].key = "ordinal";
        identity[export_identity_count++].value = ordinal;
        identity[export_identity_count].key = "function_rva";
        identity[export_identity_count++].value = function_rva;
        if (item->name != NULL) {
            identity[export_identity_count].key = "name";
            identity[export_identity_count++].value = item->name;
        }
        if (item->forwarder != NULL) {
            attributes[export_attribute_count].key = "is_forwarder";
            attributes[export_attribute_count++].value = "true";
            attributes[export_attribute_count].key = "forwarder_target";
            attributes[export_attribute_count++].value = item->forwarder;
            count = snprintf(observed, sizeof(observed), "%s", item->forwarder);
        } else {
            attributes[export_attribute_count].key = "is_forwarder";
            attributes[export_attribute_count++].value = "false";
            count = snprintf(observed, sizeof(observed), "%s",
                item->name != NULL ? item->name : ordinal);
        }
        if (count < 0 || (size_t)count >= sizeof(observed))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

        export_reference.source_id = source_id;
        export_evidence_details.observed_value = observed;
        export_evidence_details.decoder_name = "ComTrace.PE";
        export_evidence_details.decoder_version = "1";
        export_evidence_details.notes = "Static PE export table declaration";
        export_evidence.evidence_id = export_evidence_id;
        export_evidence.kind = "static_metadata";
        export_evidence.source_references = &export_reference;
        export_evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence_full(
            document, &export_evidence, NULL, &export_evidence_details);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        export_evidence_ids[0] = export_evidence_id;
        export_entity.entity_id = export_entity_id;
        export_entity.type = "binary_export";
        export_entity.evidence_ids = export_evidence_ids;
        export_entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &export_entity, identity, export_identity_count, attributes, export_attribute_count);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
        export_relationship.relationship_id = relationship_id;
        export_relationship.source_entity_id = image_id;
        export_relationship.target_entity_id = export_entity_id;
        export_relationship.type = "binary_module_has_export";
        export_relationship.state = "observed";
        export_relationship.confidence = "high";
        export_relationship.evidence_ids = export_evidence_ids;
        export_relationship.evidence_count = 1U;
        export_relationship.attributes = NULL;
        export_relationship.attribute_count = 0U;
        status = comtrace_analysis_document_add_relationship(document, &export_relationship);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }

    for (index = 0U; index < image->import_count; ++index) {
        const COMTRACE_PE_IMPORT *item = &image->imports[index];
        char import_entity_id[96], import_evidence_id[112], relationship_id[112];
        char ordinal[32], observed[1024];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[3], attributes[2];
        size_t import_identity_count = 0U;
        COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT import_reference;
        COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT import_evidence_details;
        COMTRACE_ANALYSIS_EVIDENCE_INPUT import_evidence;
        COMTRACE_ANALYSIS_ENTITY_INPUT import_entity;
        const char *import_evidence_ids[1];
        COMTRACE_ANALYSIS_RELATIONSHIP_INPUT relationship;
        int a, b, c;

        if (item->module_name == NULL || item->module_name[0] == '\0' ||
            (!item->by_ordinal && (item->symbol_name == NULL || item->symbol_name[0] == '\0')))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        a = snprintf(import_entity_id, sizeof(import_entity_id), "pe-import-%zu-%zu", image_index, index);
        b = snprintf(import_evidence_id, sizeof(import_evidence_id), "pe-import-evidence-%zu-%zu", image_index, index);
        c = snprintf(relationship_id, sizeof(relationship_id), "pe-import-link-%zu-%zu", image_index, index);
        if (a < 0 || (size_t)a >= sizeof(import_entity_id) ||
            b < 0 || (size_t)b >= sizeof(import_evidence_id) ||
            c < 0 || (size_t)c >= sizeof(relationship_id))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

        identity[import_identity_count].key = "module_name";
        identity[import_identity_count++].value = item->module_name;
        if (item->by_ordinal) {
            if (!format_unsigned(ordinal, sizeof(ordinal), item->ordinal)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            identity[import_identity_count].key = "ordinal";
            identity[import_identity_count++].value = ordinal;
        } else {
            identity[import_identity_count].key = "symbol_name";
            identity[import_identity_count++].value = item->symbol_name;
        }
        if (item->by_ordinal) {
            count = snprintf(observed, sizeof(observed), "%s!#%u",
                item->module_name, (unsigned int)item->ordinal);
        } else {
            count = snprintf(observed, sizeof(observed), "%s!%s",
                item->module_name, item->symbol_name);
        }
        if (count < 0 || (size_t)count >= sizeof(observed))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

        attributes[0].key = "import_kind";
        attributes[0].value = item->is_delay_import ? "delay_import_table" : "static_import_table";
        attributes[1].key = "by_ordinal";
        attributes[1].value = item->by_ordinal ? "true" : "false";
        import_reference.source_id = source_id;
        import_evidence_details.observed_value = observed;
        import_evidence_details.decoder_name = "ComTrace.PE";
        import_evidence_details.decoder_version = "1";
        import_evidence_details.notes = "Declared in the static PE import table; runtime load is not established";
        import_evidence.evidence_id = import_evidence_id;
        import_evidence.kind = "static_metadata";
        import_evidence.source_references = &import_reference;
        import_evidence.source_reference_count = 1U;
        status = comtrace_analysis_document_add_evidence_full(
            document, &import_evidence, NULL, &import_evidence_details);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

        import_evidence_ids[0] = import_evidence_id;
        import_entity.entity_id = import_entity_id;
        import_entity.type = "binary_import";
        import_entity.evidence_ids = import_evidence_ids;
        import_entity.evidence_count = 1U;
        status = comtrace_analysis_document_add_entity_full(
            document, &import_entity, identity, import_identity_count, attributes, 2U);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

        relationship.relationship_id = relationship_id;
        relationship.source_entity_id = image_id;
        relationship.target_entity_id = import_entity_id;
        relationship.type = "binary_module_has_import";
        relationship.state = "observed";
        relationship.confidence = "high";
        relationship.evidence_ids = import_evidence_ids;
        relationship.evidence_count = 1U;
        relationship.attributes = NULL;
        relationship.attribute_count = 0U;
        status = comtrace_analysis_document_add_relationship(document, &relationship);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }

    for (index = 0U; index < image->resource_count; ++index) {
        const COMTRACE_PE_RESOURCE *item = &image->resources[index];
        char entity_id[112], evidence_id[128], relationship_id[128];
        char language_id[32], data_rva[32], data_size[32], code_page[32];
        char manifest_length[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[3], attributes[8];
        size_t manifest_text_length = item->manifest_text != NULL ? strlen(item->manifest_text) : 0U;
        int x, y, z;
        x = snprintf(entity_id, sizeof(entity_id), "pe-resource-%zu-%zu", image_index, index);
        y = snprintf(evidence_id, sizeof(evidence_id), "pe-resource-evidence-%zu-%zu", image_index, index);
        z = snprintf(relationship_id, sizeof(relationship_id), "pe-resource-link-%zu-%zu", image_index, index);
        if (x < 0 || (size_t)x >= sizeof(entity_id) ||
            y < 0 || (size_t)y >= sizeof(evidence_id) ||
            z < 0 || (size_t)z >= sizeof(relationship_id) ||
            item->type_name == NULL || item->name == NULL || item->language_name == NULL ||
            !format_unsigned(language_id, sizeof(language_id), item->language_id) ||
            !format_unsigned(data_rva, sizeof(data_rva), item->data_rva) ||
            !format_unsigned(data_size, sizeof(data_size), item->data_size) ||
            !format_unsigned(code_page, sizeof(code_page), item->code_page) ||
            !format_unsigned(manifest_length, sizeof(manifest_length), manifest_text_length))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[0].key = "type_name";
        identity[0].value = item->type_name;
        identity[1].key = "name";
        identity[1].value = item->name;
        identity[2].key = "language";
        identity[2].value = item->language_name;
        attributes[0].key = "language_id";
        attributes[0].value = item->has_language_id ? language_id : "unknown";
        attributes[1].key = "data_rva";
        attributes[1].value = data_rva;
        attributes[2].key = "data_size";
        attributes[2].value = data_size;
        attributes[3].key = "code_page";
        attributes[3].value = code_page;
        attributes[4].key = "is_manifest";
        attributes[4].value = item->is_manifest ? "true" : "false";
        attributes[5].key = "manifest_text_length";
        attributes[5].value = manifest_length;
        attributes[6].key = "manifest_text_status";
        attributes[6].value = !item->is_manifest ? "not_applicable" :
            (item->manifest_text == NULL ? "unavailable_or_invalid_encoding" :
             (manifest_text_length > 65536U ? "omitted_above_export_limit" : "included"));
        attributes[7].key = "manifest_text";
        attributes[7].value = item->manifest_text != NULL && manifest_text_length <= 65536U ?
            item->manifest_text : "";
        status = add_pe_child_entity(document, image_id, entity_id, evidence_id,
            relationship_id, "binary_resource", "binary_module_has_resource",
            source_id, item->manifest_text != NULL && manifest_text_length <= 65536U ?
                item->manifest_text : item->name,
            "Static PE resource directory entry; manifest text is included only when valid and bounded",
            identity, 3U, attributes, 8U);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }


    if (image->has_tls_directory) {
        char entity_id[112], evidence_id[128], relationship_id[128];
        char values[6][32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[1], attributes[6];
        int x, y, z;
        x = snprintf(entity_id, sizeof(entity_id), "pe-tls-directory-%zu", image_index);
        y = snprintf(evidence_id, sizeof(evidence_id), "pe-tls-directory-evidence-%zu", image_index);
        z = snprintf(relationship_id, sizeof(relationship_id), "pe-tls-directory-link-%zu", image_index);
        if (x < 0 || (size_t)x >= sizeof(entity_id) ||
            y < 0 || (size_t)y >= sizeof(evidence_id) ||
            z < 0 || (size_t)z >= sizeof(relationship_id) ||
            !format_unsigned(values[0], sizeof(values[0]), image->tls_start_raw_data_va) ||
            !format_unsigned(values[1], sizeof(values[1]), image->tls_end_raw_data_va) ||
            !format_unsigned(values[2], sizeof(values[2]), image->tls_index_va) ||
            !format_unsigned(values[3], sizeof(values[3]), image->tls_zero_fill_size) ||
            !format_unsigned(values[4], sizeof(values[4]), image->tls_characteristics) ||
            !format_unsigned(values[5], sizeof(values[5]), image->tls_callback_count))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[0].key = "kind";
        identity[0].value = "tls_directory";
        attributes[0].key = "start_raw_data_va";
        attributes[0].value = values[0];
        attributes[1].key = "end_raw_data_va";
        attributes[1].value = values[1];
        attributes[2].key = "index_va";
        attributes[2].value = values[2];
        attributes[3].key = "zero_fill_size";
        attributes[3].value = values[3];
        attributes[4].key = "characteristics";
        attributes[4].value = values[4];
        attributes[5].key = "callback_count";
        attributes[5].value = values[5];
        status = add_pe_child_entity(document, image_id, entity_id, evidence_id,
            relationship_id, "binary_tls_directory", "binary_module_has_tls_directory",
            source_id, values[5], "Static PE TLS directory metadata; callback addresses do not prove execution",
            identity, 1U, attributes, 6U);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }

    for (index = 0U; index < image->tls_callback_count; ++index) {
        char entity_id[112], evidence_id[128], relationship_id[128], callback_rva[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[1], attributes[1];
        int x, y, z;
        x = snprintf(entity_id, sizeof(entity_id), "pe-tls-callback-%zu-%zu", image_index, index);
        y = snprintf(evidence_id, sizeof(evidence_id), "pe-tls-callback-evidence-%zu-%zu", image_index, index);
        z = snprintf(relationship_id, sizeof(relationship_id), "pe-tls-callback-link-%zu-%zu", image_index, index);
        if (x < 0 || (size_t)x >= sizeof(entity_id) ||
            y < 0 || (size_t)y >= sizeof(evidence_id) ||
            z < 0 || (size_t)z >= sizeof(relationship_id) ||
            !format_unsigned(callback_rva, sizeof(callback_rva), image->tls_callbacks[index].rva))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[0].key = "rva";
        identity[0].value = callback_rva;
        attributes[0].key = "observation";
        attributes[0].value = "static_tls_callback_address";
        status = add_pe_child_entity(document, image_id, entity_id, evidence_id,
            relationship_id, "binary_tls_callback", "binary_module_has_tls_callback",
            source_id, callback_rva, "Address listed in the static PE TLS callback array; execution is not established",
            identity, 1U, attributes, 1U);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }

    if (image->has_load_config) {
        const COMTRACE_PE_LOAD_CONFIG *config = &image->load_config;
        char entity_id[112], evidence_id[128], relationship_id[128];
        char values[12][32];
        static const char *const keys[11] = {
            "declared_size", "timestamp", "major_version", "minor_version",
            "security_cookie_va", "seh_handler_table_va", "seh_handler_count",
            "guard_cf_check_va", "guard_cf_dispatch_va", "guard_cf_function_table_va",
            "guard_cf_function_count"
        };
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[1], attributes[12];
        int x, y, z;
        x = snprintf(entity_id, sizeof(entity_id), "pe-load-config-%zu", image_index);
        y = snprintf(evidence_id, sizeof(evidence_id), "pe-load-config-evidence-%zu", image_index);
        z = snprintf(relationship_id, sizeof(relationship_id), "pe-load-config-link-%zu", image_index);
        if (x < 0 || (size_t)x >= sizeof(entity_id) ||
            y < 0 || (size_t)y >= sizeof(evidence_id) ||
            z < 0 || (size_t)z >= sizeof(relationship_id) ||
            !format_unsigned(values[0], sizeof(values[0]), config->declared_size) ||
            !format_unsigned(values[1], sizeof(values[1]), config->timestamp) ||
            !format_unsigned(values[2], sizeof(values[2]), config->major_version) ||
            !format_unsigned(values[3], sizeof(values[3]), config->minor_version) ||
            !format_unsigned(values[4], sizeof(values[4]), config->security_cookie_va) ||
            !format_unsigned(values[5], sizeof(values[5]), config->seh_handler_table_va) ||
            !format_unsigned(values[6], sizeof(values[6]), config->seh_handler_count) ||
            !format_unsigned(values[7], sizeof(values[7]), config->guard_cf_check_va) ||
            !format_unsigned(values[8], sizeof(values[8]), config->guard_cf_dispatch_va) ||
            !format_unsigned(values[9], sizeof(values[9]), config->guard_cf_function_table_va) ||
            !format_unsigned(values[10], sizeof(values[10]), config->guard_cf_function_count))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[0].key = "kind";
        identity[0].value = "load_configuration";
        for (x = 0; x < 11; ++x) {
            attributes[x].key = keys[x];
            attributes[x].value = values[x];
        }
        if (!format_unsigned(values[11], sizeof(values[11]), config->guard_flags))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        attributes[11].key = "guard_flags";
        attributes[11].value = values[11];
        status = add_pe_child_entity(document, image_id, entity_id, evidence_id,
            relationship_id, "binary_load_configuration", "binary_module_has_load_configuration",
            source_id, values[0], "Version-sized PE load configuration summary; only fields present in the declared structure size are read",
            identity, 1U, attributes, 12U);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }

    for (index = 0U; index < image->debug_entry_count; ++index) {
        const COMTRACE_PE_DEBUG_ENTRY *item = &image->debug_entries[index];
        char entity_id[112], evidence_id[128], relationship_id[128];
        char values[6][32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT identity[2], attributes[7];
        int x, y, z;
        x = snprintf(entity_id, sizeof(entity_id), "pe-debug-entry-%zu-%zu", image_index, index);
        y = snprintf(evidence_id, sizeof(evidence_id), "pe-debug-entry-evidence-%zu-%zu", image_index, index);
        z = snprintf(relationship_id, sizeof(relationship_id), "pe-debug-entry-link-%zu-%zu", image_index, index);
        if (x < 0 || (size_t)x >= sizeof(entity_id) ||
            y < 0 || (size_t)y >= sizeof(evidence_id) ||
            z < 0 || (size_t)z >= sizeof(relationship_id) ||
            !format_unsigned(values[0], sizeof(values[0]), item->type) ||
            !format_unsigned(values[1], sizeof(values[1]), item->data_size) ||
            !format_unsigned(values[2], sizeof(values[2]), item->data_rva) ||
            !format_unsigned(values[3], sizeof(values[3]), item->data_offset) ||
            !format_unsigned(values[4], sizeof(values[4]), item->timestamp) ||
            !format_unsigned(values[5], sizeof(values[5]), item->pdb_age))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        identity[0].key = "debug_type";
        identity[0].value = values[0];
        identity[1].key = "data_rva";
        identity[1].value = values[2];
        attributes[0].key = "data_size";
        attributes[0].value = values[1];
        attributes[1].key = "data_offset";
        attributes[1].value = values[3];
        attributes[2].key = "timestamp";
        attributes[2].value = values[4];
        attributes[3].key = "has_pdb_info";
        attributes[3].value = item->has_pdb_info ? "true" : "false";
        attributes[4].key = "pdb_guid";
        attributes[4].value = item->has_pdb_info ? item->pdb_guid : "";
        attributes[5].key = "pdb_age";
        attributes[5].value = values[5];
        attributes[6].key = "pdb_path";
        attributes[6].value = item->pdb_path != NULL ? item->pdb_path : "";
        status = add_pe_child_entity(document, image_id, entity_id, evidence_id,
            relationship_id, "binary_debug_entry", "binary_module_has_debug_entry",
            source_id, item->pdb_path != NULL ? item->pdb_path : values[0],
            "Static PE debug-directory record; CodeView PDB identity is reported as an embedded reference only",
            identity, 2U, attributes, 7U);
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }

    return COMTRACE_ANALYSIS_SUCCESS;
}

static COMTRACE_ANALYSIS_STATUS add_comparison_record(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *entity_id,
    const char *evidence_id,
    const char *entity_type,
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *identity,
    size_t identity_count,
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *attributes,
    size_t attribute_count,
    const char *left_source_id,
    const char *right_source_id,
    const char *notes)
{
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT references[2];
    COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT details;
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence;
    COMTRACE_ANALYSIS_ENTITY_INPUT entity;
    const char *evidence_ids[1];
    COMTRACE_ANALYSIS_STATUS status;

    references[0].source_id = left_source_id;
    references[1].source_id = right_source_id;
    details.observed_value = NULL;
    details.decoder_name = "ComTrace.TraceCompare";
    details.decoder_version = "1";
    details.notes = notes;
    evidence.evidence_id = evidence_id;
    evidence.kind = "correlation_result";
    evidence.source_references = references;
    evidence.source_reference_count = 2U;
    status = comtrace_analysis_document_add_evidence_full(
        document, &evidence, NULL, &details);
    if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    evidence_ids[0] = evidence_id;
    entity.entity_id = entity_id;
    entity.type = entity_type;
    entity.evidence_ids = evidence_ids;
    entity.evidence_count = 1U;
    return comtrace_analysis_document_add_entity_full(
        document, &entity, identity, identity_count, attributes, attribute_count);
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_trace_comparison(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_TRACE_COMPARISON *comparison,
    const char *left_source_id,
    const char *right_source_id)
{
    char entity_id[96], evidence_id[112];
    char values[12][32];
    COMTRACE_ANALYSIS_PROPERTY_INPUT identity[2], attributes[12];
    size_t base_index, index;
    int count;
    COMTRACE_ANALYSIS_STATUS status;

    if (document == NULL || comparison == NULL ||
        left_source_id == NULL || left_source_id[0] == '\0' ||
        right_source_id == NULL || right_source_id[0] == '\0' ||
        (comparison->event_type_diff_count != 0U && comparison->event_type_diffs == NULL) ||
        (comparison->object_diff_count != 0U && comparison->object_diffs == NULL) ||
        (comparison->lifetime_object_diff_count != 0U && comparison->lifetime_object_diffs == NULL))
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    base_index = document->entity_count;
    count = snprintf(entity_id, sizeof(entity_id), "trace-comparison-%zu", base_index);
    if (count < 0 || (size_t)count >= sizeof(entity_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    count = snprintf(evidence_id, sizeof(evidence_id), "trace-comparison-evidence-%zu", base_index);
    if (count < 0 || (size_t)count >= sizeof(evidence_id)) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    identity[0].key = "left_source_id";
    identity[0].value = left_source_id;
    identity[1].key = "right_source_id";
    identity[1].value = right_source_id;
    {
        const unsigned long long totals[12] = {
            comparison->added_event_types, comparison->removed_event_types,
            comparison->changed_event_types, comparison->added_objects,
            comparison->removed_objects, comparison->changed_objects,
            comparison->added_lifetime_objects, comparison->removed_lifetime_objects,
            comparison->changed_lifetime_objects,
            comparison->left.total_events, comparison->right.total_events,
            comparison->left.process_lifecycle_failures + comparison->right.process_lifecycle_failures
        };
        static const char *const keys[12] = {
            "added_event_types", "removed_event_types", "changed_event_types",
            "added_objects", "removed_objects", "changed_objects",
            "added_lifetime_objects", "removed_lifetime_objects", "changed_lifetime_objects",
            "left_total_events", "right_total_events", "process_lifecycle_failures"
        };
        for (index = 0U; index < 12U; ++index) {
            if (!format_unsigned(values[index], sizeof(values[index]), totals[index]))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            attributes[index].key = keys[index];
            attributes[index].value = values[index];
        }
    }
    status = add_comparison_record(document, entity_id, evidence_id, "trace_comparison",
        identity, 2U, attributes, 12U, left_source_id, right_source_id,
        "Summary of differences between two ETL or CTRA trace inputs");
    if (status != COMTRACE_ANALYSIS_SUCCESS) return status;

    for (index = 0U; index < comparison->event_type_diff_count; ++index) {
        const COMTRACE_EVENT_TYPE_DIFF *item = &comparison->event_type_diffs[index];
        char id[112], evidence[128], provider[48], fields[7][32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT item_identity[8], item_attributes[2];
        int a_id, a_ev;
        a_id = snprintf(id, sizeof(id), "trace-event-diff-%zu-%zu", base_index, index);
        a_ev = snprintf(evidence, sizeof(evidence), "trace-event-diff-evidence-%zu-%zu", base_index, index);
        if (a_id < 0 || (size_t)a_id >= sizeof(id) || a_ev < 0 || (size_t)a_ev >= sizeof(evidence) ||
            !format_guid(provider, sizeof(provider), &item->provider_id) ||
            !format_unsigned(fields[0], sizeof(fields[0]), item->descriptor.Id) ||
            !format_unsigned(fields[1], sizeof(fields[1]), item->descriptor.Version) ||
            !format_unsigned(fields[2], sizeof(fields[2]), item->descriptor.Channel) ||
            !format_unsigned(fields[3], sizeof(fields[3]), item->descriptor.Level) ||
            !format_unsigned(fields[4], sizeof(fields[4]), item->descriptor.Opcode) ||
            !format_unsigned(fields[5], sizeof(fields[5]), item->descriptor.Task) ||
            !format_unsigned(fields[6], sizeof(fields[6]), item->descriptor.Keyword))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        item_identity[0].key = "provider_id"; item_identity[0].value = provider;
        item_identity[1].key = "event_id"; item_identity[1].value = fields[0];
        item_identity[2].key = "version"; item_identity[2].value = fields[1];
        item_identity[3].key = "channel"; item_identity[3].value = fields[2];
        item_identity[4].key = "level"; item_identity[4].value = fields[3];
        item_identity[5].key = "opcode"; item_identity[5].value = fields[4];
        item_identity[6].key = "task"; item_identity[6].value = fields[5];
        item_identity[7].key = "keyword"; item_identity[7].value = fields[6];
        {
            char left_count[32], right_count[32];
            if (!format_unsigned(left_count, sizeof(left_count), item->left_count) ||
                !format_unsigned(right_count, sizeof(right_count), item->right_count))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            item_attributes[0].key = "left_count"; item_attributes[0].value = left_count;
            item_attributes[1].key = "right_count"; item_attributes[1].value = right_count;
            status = add_comparison_record(document, id, evidence, "trace_event_type_diff",
                item_identity, 8U, item_attributes, 2U, left_source_id, right_source_id,
                "Event descriptor frequency difference between trace inputs");
        }
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }

    for (index = 0U; index < comparison->object_diff_count; ++index) {
        const COMTRACE_OBJECT_DIFF *item = &comparison->object_diffs[index];
        char id[112], evidence[128], pid[32], generation[32], object[32], changed[32];
        COMTRACE_ANALYSIS_PROPERTY_INPUT item_identity[3], item_attributes[3];
        size_t identity_count = 0U;
        int a_id, a_ev;
        a_id = snprintf(id, sizeof(id), "trace-object-diff-%zu-%zu", base_index, index);
        a_ev = snprintf(evidence, sizeof(evidence), "trace-object-diff-evidence-%zu-%zu", base_index, index);
        if (a_id < 0 || (size_t)a_id >= sizeof(id) || a_ev < 0 || (size_t)a_ev >= sizeof(evidence) ||
            !format_unsigned(pid, sizeof(pid), item->process_id) ||
            !format_unsigned(object, sizeof(object), item->object_id) ||
            !format_unsigned(changed, sizeof(changed), item->changed_fields))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        item_identity[identity_count].key = "process_id";
        item_identity[identity_count++].value = pid;
        if (item->has_process_generation) {
            if (!format_unsigned(generation, sizeof(generation), item->process_generation))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            item_identity[identity_count].key = "process_generation";
            item_identity[identity_count++].value = generation;
        }
        item_identity[identity_count].key = "object_id";
        item_identity[identity_count++].value = object;
        item_attributes[0].key = "present_in_left"; item_attributes[0].value = item->present_in_left ? "true" : "false";
        item_attributes[1].key = "present_in_right"; item_attributes[1].value = item->present_in_right ? "true" : "false";
        item_attributes[2].key = "changed_fields"; item_attributes[2].value = changed;
        status = add_comparison_record(document, id, evidence, "trace_object_diff",
            item_identity, identity_count, item_attributes, 3U, left_source_id, right_source_id,
            "COM object identity comparison result");
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }

    for (index = 0U; index < comparison->lifetime_object_diff_count; ++index) {
        const COMTRACE_LIFETIME_OBJECT_DIFF *item = &comparison->lifetime_object_diffs[index];
        char id[112], evidence[128], pid[32], generation[32], object[32], changed[32], instrumentation[48];
        COMTRACE_ANALYSIS_PROPERTY_INPUT item_identity[4], item_attributes[3];
        size_t identity_count = 0U;
        int a_id, a_ev;
        a_id = snprintf(id, sizeof(id), "trace-lifetime-diff-%zu-%zu", base_index, index);
        a_ev = snprintf(evidence, sizeof(evidence), "trace-lifetime-diff-evidence-%zu-%zu", base_index, index);
        if (a_id < 0 || (size_t)a_id >= sizeof(id) || a_ev < 0 || (size_t)a_ev >= sizeof(evidence) ||
            !format_unsigned(pid, sizeof(pid), item->process_id) ||
            !format_unsigned(object, sizeof(object), item->object_instance_id) ||
            !format_unsigned(changed, sizeof(changed), item->changed_fields))
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        item_identity[identity_count].key = "process_id";
        item_identity[identity_count++].value = pid;
        if (item->has_process_generation) {
            if (!format_unsigned(generation, sizeof(generation), item->process_generation))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            item_identity[identity_count].key = "process_generation";
            item_identity[identity_count++].value = generation;
        }
        item_identity[identity_count].key = "object_instance_id";
        item_identity[identity_count++].value = object;
        if (item->has_instrumentation_id) {
            if (!format_guid(instrumentation, sizeof(instrumentation), &item->instrumentation_id))
                return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
            item_identity[identity_count].key = "instrumentation_id";
            item_identity[identity_count++].value = instrumentation;
        }
        item_attributes[0].key = "present_in_left"; item_attributes[0].value = item->present_in_left ? "true" : "false";
        item_attributes[1].key = "present_in_right"; item_attributes[1].value = item->present_in_right ? "true" : "false";
        item_attributes[2].key = "changed_fields"; item_attributes[2].value = changed;
        status = add_comparison_record(document, id, evidence, "trace_lifetime_object_diff",
            item_identity, identity_count, item_attributes, 3U, left_source_id, right_source_id,
            "COM lifetime instrumentation object comparison result");
        if (status != COMTRACE_ANALYSIS_SUCCESS) return status;
    }
    return COMTRACE_ANALYSIS_SUCCESS;
}
