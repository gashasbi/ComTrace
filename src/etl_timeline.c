#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ws2tcpip.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <wchar.h>
#include <sddl.h>
#include "etl_inspect_internal.h"
#include "etl_value.h"
#include "com_event.h"
#include "ole_event.h"
#include "event_record.h"
#include "event_catalog.h"
#include "com_identity.h"
#include "etl_decoder.h"
#include "etl_property_format.h"
#include "etl_property_print.h"
#include "com_timeline.h"
#include "relationship_graph.h"
#include "ole_timeline.h"
#include "rpc_timeline.h"
#include "rpc_endpoint.h"
#include "dde_event.h"
#include "dde_timeline.h"
#include "process_lifecycle.h"
#include "image_lifecycle.h"
#include "com_lifetime_analysis.h"
#include "analysis_adapters.h"
#include "etl_clock.h"
#include "etl_graph_report.h"
#include "etl_search_filter.h"
#include "comtrace_analysis.h"

void comtrace_etl_add_com_timeline_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
)
{
    const wchar_t *operation = NULL;
    const wchar_t *phase = NULL;
    COMTRACE_TIMELINE_EVENT timeline_event;
    COMTRACE_COM_OBJECT_IDENTITY object_identity;
    COMTRACE_ACTIVITY_IDS activity_ids;
    ULONG hresult_bits = 0U;
    LONG hresult = 0;
    COMTRACE_IDENTITY_STATUS identity_status;

    if (context == NULL || event_record == NULL) {
        return;
    }

    if (!comtrace_classify_com_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &operation,
            &phase)) {
        return;
    }

    if (wcscmp(phase, L"start") != 0 && wcscmp(phase, L"stop") != 0) {
        return;
    }

    ZeroMemory(&timeline_event, sizeof(timeline_event));
    timeline_event.operation = operation;
    timeline_event.phase = wcscmp(phase, L"start") == 0
        ? COMTRACE_TIMELINE_PHASE_START
        : COMTRACE_TIMELINE_PHASE_STOP;
    timeline_event.process_id = event_record->EventHeader.ProcessId;
    timeline_event.thread_id = event_record->EventHeader.ThreadId;
    timeline_event.timestamp = (ULONGLONG)event_record->EventHeader.TimeStamp.QuadPart;

    if (comtrace_extract_com_object_identity(
            event_record,
            &object_identity
        ) == COMTRACE_IDENTITY_SUCCESS) {
        timeline_event.object_identity = &object_identity;
        timeline_event.has_call_trace_id = object_identity.has_call_trace_id;
        timeline_event.call_trace_id = object_identity.call_trace_id;
    }

    if (comtrace_extract_activity_ids(event_record, &activity_ids) ==
        COMTRACE_IDENTITY_SUCCESS) {
        timeline_event.activity_ids = &activity_ids;
    }

    if (timeline_event.phase == COMTRACE_TIMELINE_PHASE_STOP) {
        identity_status = comtrace_extract_int32_property(
            event_record,
            L"HRESULT",
            &hresult
        );
        if (identity_status == COMTRACE_IDENTITY_SUCCESS) {
            timeline_event.has_hresult = TRUE;
            timeline_event.hresult = (HRESULT)hresult;
        } else if (comtrace_extract_uint32_property(
                       event_record,
                       L"HRESULT",
                       &hresult_bits
                   ) == COMTRACE_IDENTITY_SUCCESS) {
            timeline_event.has_hresult = TRUE;
            timeline_event.hresult = (HRESULT)hresult_bits;
        }
    }

    if (comtrace_timeline_add_event(&context->timeline, &timeline_event) !=
        COMTRACE_TIMELINE_SUCCESS) {
        context->timeline_status = COMTRACE_TIMELINE_ALLOCATION_FAILED;
    }
}

void comtrace_etl_add_rpcss_endpoint_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
)
{
    const wchar_t *event_name = NULL;
    COMTRACE_RPC_ENDPOINT_EVENT endpoint_event;
    wchar_t protocol[64];
    wchar_t endpoint[128];
    COMTRACE_IDENTITY_STATUS identity_status;

    if (context == NULL ||
        event_record == NULL ||
        !comtrace_classify_rpcss_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &event_name
        )) {
        return;
    }

    ZeroMemory(&endpoint_event, sizeof(endpoint_event));
    ZeroMemory(protocol, sizeof(protocol));
    ZeroMemory(endpoint, sizeof(endpoint));
    endpoint_event.phase = wcscmp(event_name, L"InterfaceRegister") == 0
        ? COMTRACE_RPC_ENDPOINT_REGISTER
        : COMTRACE_RPC_ENDPOINT_UNREGISTER;
    endpoint_event.event_process_id = event_record->EventHeader.ProcessId;
    endpoint_event.timestamp =
        (ULONGLONG)event_record->EventHeader.TimeStamp.QuadPart;

    identity_status = comtrace_extract_guid_property(
        event_record,
        L"InterfaceUUID",
        &endpoint_event.interface_uuid
    );
    if (identity_status != COMTRACE_IDENTITY_SUCCESS) {
        return;
    }
    {
        GUID empty_interface_uuid = {0};
        if (memcmp(
                &endpoint_event.interface_uuid,
                &empty_interface_uuid,
                sizeof(GUID)
            ) == 0) {
            return;
        }
    }

    if (comtrace_extract_guid_property(
            event_record,
            L"ObjectUUID",
            &endpoint_event.object_uuid
        ) == COMTRACE_IDENTITY_SUCCESS) {
        endpoint_event.has_object_uuid = TRUE;
    }
    if (comtrace_extract_string_property(
            event_record,
            L"Protocol",
            protocol,
            _countof(protocol)
        ) == COMTRACE_IDENTITY_SUCCESS) {
        endpoint_event.protocol = protocol;
    }
    if (comtrace_extract_string_property(
            event_record,
            L"EndPoint",
            endpoint,
            _countof(endpoint)
        ) == COMTRACE_IDENTITY_SUCCESS) {
        endpoint_event.endpoint = endpoint;
    }

    if (comtrace_rpc_endpoint_catalog_add(
            &context->rpc_endpoint_catalog,
            &endpoint_event
        ) != COMTRACE_RPC_ENDPOINT_SUCCESS) {
        context->rpc_endpoint_status = COMTRACE_RPC_ENDPOINT_ALLOCATION_FAILED;
    }
}

static const wchar_t *rpc_endpoint_location_name(
    COMTRACE_RPC_ENDPOINT_LOCATION location
)
{
    switch (location) {
    case COMTRACE_RPC_ENDPOINT_LOCATION_LOCAL:
        return L"local";
    case COMTRACE_RPC_ENDPOINT_LOCATION_NETWORK:
        return L"network";
    default:
        return L"unknown";
    }
}

void comtrace_etl_print_rpc_endpoint_summary(
    const ETL_INSPECT_CONTEXT *context
)
{
    size_t count;
    size_t index;
    ULONGLONG active = 0ULL;
    ULONGLONG registered = 0ULL;
    ULONGLONG unregistered = 0ULL;

    if (context == NULL) {
        return;
    }

    wprintf(L"\nRPCSS endpoint registration summary\n");
    if (context->rpc_endpoint_status != COMTRACE_RPC_ENDPOINT_SUCCESS) {
        wprintf(L"  status=unavailable reason=allocation_failed\n");
        return;
    }

    count = comtrace_rpc_endpoint_catalog_count(&context->rpc_endpoint_catalog);
    for (index = 0U; index < count; ++index) {
        const COMTRACE_RPC_ENDPOINT_RECORD *record =
            comtrace_rpc_endpoint_catalog_get(&context->rpc_endpoint_catalog, index);
        if (record == NULL) {
            continue;
        }
        if (record->is_active) {
            ++active;
        }
        if (record->has_registration) {
            ++registered;
        }
        if (record->has_unregistration) {
            ++unregistered;
        }
    }

    wprintf(L"  Endpoint records: %llu\n", (unsigned long long)count);
    wprintf(L"  Registrations observed: %llu\n", (unsigned long long)registered);
    wprintf(L"  Unregistrations observed: %llu\n", (unsigned long long)unregistered);
    wprintf(L"  Active registrations: %llu\n", (unsigned long long)active);
    wprintf(L"  Unmatched unregistrations: %llu\n",
        (unsigned long long)context->rpc_endpoint_catalog.unmatched_unregistrations);
    wprintf(L"  Duplicate registrations: %llu\n",
        (unsigned long long)context->rpc_endpoint_catalog.duplicate_registrations);

    for (index = 0U; index < count && index < 100U; ++index) {
        const COMTRACE_RPC_ENDPOINT_RECORD *record =
            comtrace_rpc_endpoint_catalog_get(&context->rpc_endpoint_catalog, index);
        if (record == NULL) {
            continue;
        }

        wprintf(L"  rpcss_endpoint interface_uuid=");
        comtrace_etl_print_guid(&record->interface_uuid);
        if (record->has_object_uuid) {
            wprintf(L" object_uuid=");
            comtrace_etl_print_guid(&record->object_uuid);
        }
        wprintf(
            L" protocol=%ls endpoint=%ls location=%ls state=%ls observer_pid=%lu\n",
            record->protocol[0] == L'\0' ? L"unknown" : record->protocol,
            record->endpoint[0] == L'\0' ? L"unknown" : record->endpoint,
            rpc_endpoint_location_name(record->location),
            record->is_active ? L"registered" :
                (record->has_registration ? L"unregistered" : L"unmatched-unregister"),
            (unsigned long)record->event_process_id
        );
    }
    if (count > 100U) {
        wprintf(L"  endpoint_display_limit=100 remaining=%llu\n",
            (unsigned long long)(count - 100U));
    }
}

void comtrace_etl_add_rpc_timeline_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
)
{
    const wchar_t *operation = NULL;
    const wchar_t *phase = NULL;
    COMTRACE_ACTIVITY_IDS activity_ids;
    COMTRACE_RPC_TIMELINE_EVENT timeline_event;
    wchar_t protocol[64];
    wchar_t network_address[128];
    wchar_t endpoint[128];

    if (context == NULL ||
        event_record == NULL ||
        !comtrace_classify_rpc_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &operation,
            &phase)) {
        return;
    }

    if (wcscmp(phase, L"start") != 0 &&
        wcscmp(phase, L"stop") != 0) {
        return;
    }

    ZeroMemory(&timeline_event, sizeof(timeline_event));
    ZeroMemory(&activity_ids, sizeof(activity_ids));
    ZeroMemory(protocol, sizeof(protocol));
    ZeroMemory(network_address, sizeof(network_address));
    ZeroMemory(endpoint, sizeof(endpoint));
    timeline_event.operation = operation;
    timeline_event.phase = wcscmp(phase, L"start") == 0
        ? COMTRACE_RPC_TIMELINE_PHASE_START
        : COMTRACE_RPC_TIMELINE_PHASE_STOP;
    timeline_event.process_id = event_record->EventHeader.ProcessId;
    timeline_event.thread_id = event_record->EventHeader.ThreadId;
    timeline_event.timestamp =
        (ULONGLONG)event_record->EventHeader.TimeStamp.QuadPart;

    if (comtrace_extract_activity_ids(event_record, &activity_ids) ==
        COMTRACE_IDENTITY_SUCCESS) {
        timeline_event.activity_ids = &activity_ids;
    }
    if (comtrace_extract_guid_property(
            event_record,
            L"InterfaceUuid",
            &timeline_event.interface_uuid
        ) == COMTRACE_IDENTITY_SUCCESS) {
        timeline_event.has_interface_uuid = TRUE;
    }
    if (comtrace_extract_uint32_property(
            event_record,
            L"ProcNum",
            &timeline_event.procedure_number
        ) == COMTRACE_IDENTITY_SUCCESS) {
        timeline_event.has_procedure_number = TRUE;
    }
    if (comtrace_extract_string_property(
            event_record,
            L"Protocol",
            protocol,
            _countof(protocol)
        ) == COMTRACE_IDENTITY_SUCCESS) {
        timeline_event.protocol = protocol;
    }
    if (comtrace_extract_string_property(
            event_record,
            L"NetworkAddress",
            network_address,
            _countof(network_address)
        ) == COMTRACE_IDENTITY_SUCCESS) {
        timeline_event.network_address = network_address;
    }
    if (comtrace_extract_string_property(
            event_record,
            L"Endpoint",
            endpoint,
            _countof(endpoint)
        ) == COMTRACE_IDENTITY_SUCCESS) {
        timeline_event.endpoint = endpoint;
    }

    if (timeline_event.phase == COMTRACE_RPC_TIMELINE_PHASE_STOP) {
        if (comtrace_extract_uint32_property(
                event_record,
                L"Status",
                &timeline_event.status
            ) == COMTRACE_IDENTITY_SUCCESS ||
            comtrace_extract_uint32_property(
                event_record,
                L"ErrorCode",
                &timeline_event.status
            ) == COMTRACE_IDENTITY_SUCCESS) {
            timeline_event.has_status = TRUE;
        }
    }

    if (comtrace_rpc_timeline_add_event(
            &context->rpc_timeline,
            &timeline_event
        ) != COMTRACE_RPC_TIMELINE_SUCCESS) {
        context->rpc_timeline_status = COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
    }
}

static const wchar_t *com_timeline_match_name(
    COMTRACE_TIMELINE_MATCH_TYPE match_type
)
{
    switch (match_type) {
    case COMTRACE_TIMELINE_MATCH_CALL_TRACE_ID:
        return L"CallTraceId";
    case COMTRACE_TIMELINE_MATCH_ACTIVITY_ID:
        return L"ActivityId";
    case COMTRACE_TIMELINE_MATCH_PROCESS_THREAD:
        return L"process_thread_operation";
    default:
        return L"none";
    }
}

static const wchar_t *rpc_role_name(COMTRACE_RPC_ROLE role)
{
    switch (role) {
    case COMTRACE_RPC_ROLE_CLIENT:
        return L"client";
    case COMTRACE_RPC_ROLE_SERVER:
        return L"server";
    case COMTRACE_RPC_ROLE_FUNCTION:
        return L"function";
    default:
        return L"unknown";
    }
}

static const wchar_t *rpc_location_name(COMTRACE_RPC_LOCATION location)
{
    switch (location) {
    case COMTRACE_RPC_LOCATION_LOCAL:
        return L"local";
    case COMTRACE_RPC_LOCATION_NETWORK:
        return L"network";
    default:
        return L"unknown";
    }
}

static const wchar_t *rpc_correlation_name(
    COMTRACE_RPC_CORRELATION_TYPE correlation_type
)
{
    switch (correlation_type) {
    case COMTRACE_RPC_CORRELATION_ACTIVITY_ID:
        return L"activity_id";
    case COMTRACE_RPC_CORRELATION_RELATED_ACTIVITY_ID:
        return L"related_activity_id";
    case COMTRACE_RPC_CORRELATION_ENDPOINT_TIME:
        return L"endpoint_time";
    default:
        return L"none";
    }
}

static const wchar_t *rpc_timeline_match_name(
    COMTRACE_RPC_TIMELINE_MATCH_TYPE match_type
)
{
    switch (match_type) {
    case COMTRACE_RPC_TIMELINE_MATCH_ACTIVITY_ID:
        return L"ActivityId";
    case COMTRACE_RPC_TIMELINE_MATCH_RELATED_ACTIVITY_ID:
        return L"RelatedActivityId";
    case COMTRACE_RPC_TIMELINE_MATCH_PROCESS_THREAD:
        return L"process_thread_operation";
    default:
        return L"none";
    }
}

void comtrace_etl_link_rpc_records_to_endpoints(ETL_INSPECT_CONTEXT *context)
{
    size_t index;

    if (context == NULL) {
        return;
    }

    for (index = 0U; index < context->rpc_timeline.record_count; ++index) {
        COMTRACE_RPC_TIMELINE_RECORD *record =
            &context->rpc_timeline.records[index];
        size_t endpoint_index = 0U;
        BOOL found = FALSE;
        BOOL ambiguous = FALSE;

        record->has_endpoint_registration = FALSE;
        record->endpoint_record_index = 0U;
        record->endpoint_match_ambiguous = FALSE;
        if (!record->has_interface_uuid ||
            record->protocol[0] == L'\0' ||
            record->endpoint[0] == L'\0' ||
            !record->has_start) {
            continue;
        }

        if (comtrace_rpc_endpoint_catalog_find(
                &context->rpc_endpoint_catalog,
                &record->interface_uuid,
                record->protocol,
                record->endpoint,
                record->start_timestamp,
                &endpoint_index,
                &found,
                &ambiguous
            ) != COMTRACE_RPC_ENDPOINT_SUCCESS) {
            continue;
        }

        record->endpoint_match_ambiguous = ambiguous;
        if (found && !ambiguous &&
            endpoint_index < context->rpc_endpoint_catalog.record_count) {
            const COMTRACE_RPC_ENDPOINT_RECORD *endpoint_record =
                &context->rpc_endpoint_catalog.records[endpoint_index];
            if (endpoint_record->has_registration) {
                record->has_endpoint_registration = TRUE;
                record->endpoint_record_index = endpoint_index;
            }
        }
    }
}

static const wchar_t *rpc_record_outcome(
    const COMTRACE_RPC_TIMELINE_RECORD *record
)
{
    if (record->has_start && !record->has_stop) {
        return L"incomplete_start";
    }
    if (!record->has_start && record->has_stop) {
        return L"unmatched_stop";
    }
    if (record->invalid_duration_order) {
        return L"invalid_duration";
    }
    if (record->has_status) {
        return record->status_is_failure ? L"failed" : L"success";
    }
    return L"status_unknown";
}

void comtrace_etl_print_rpc_timeline_summary(
    const ETL_INSPECT_CONTEXT *context
)
{
    size_t count;
    size_t index;
    ULONGLONG matched = 0ULL;
    ULONGLONG matched_by_activity_id = 0ULL;
    ULONGLONG matched_by_related_activity_id = 0ULL;
    ULONGLONG matched_by_process_thread = 0ULL;
    ULONGLONG incomplete_starts = 0ULL;
    ULONGLONG failed_calls = 0ULL;
    ULONGLONG status_unknown_calls = 0ULL;
    ULONGLONG linked_endpoints = 0ULL;
    ULONGLONG ambiguous_endpoints = 0ULL;
    ULONGLONG linked_com_operations = 0ULL;
    ULONGLONG ambiguous_com_operations = 0ULL;
    ULONGLONG network_rpc_com_links = 0ULL;
    ULONGLONG local_rpc_com_links = 0ULL;
    ULONGLONG correlated_by_endpoint_time = 0ULL;

    if (context == NULL) {
        return;
    }

    wprintf(L"\nRPC call timeline summary\n");
    if (context->rpc_timeline_status != COMTRACE_RPC_TIMELINE_SUCCESS) {
        wprintf(L"  status=unavailable reason=allocation_failed\n");
        return;
    }

    count = comtrace_rpc_timeline_count(&context->rpc_timeline);
    for (index = 0U; index < count; ++index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record =
            comtrace_rpc_timeline_get(&context->rpc_timeline, index);

        if (record == NULL) {
            continue;
        }
        if (record->has_correlated_record &&
            index < record->correlated_record_index &&
            record->correlation_type == COMTRACE_RPC_CORRELATION_ENDPOINT_TIME) {
            ++correlated_by_endpoint_time;
        }
        if (record->has_start && record->has_stop) {
            ++matched;
            if (record->match_type == COMTRACE_RPC_TIMELINE_MATCH_ACTIVITY_ID) {
                ++matched_by_activity_id;
            } else if (record->match_type == COMTRACE_RPC_TIMELINE_MATCH_RELATED_ACTIVITY_ID) {
                ++matched_by_related_activity_id;
            } else if (record->match_type == COMTRACE_RPC_TIMELINE_MATCH_PROCESS_THREAD) {
                ++matched_by_process_thread;
            }
        } else if (record->has_start) {
            ++incomplete_starts;
        }
        if (record->has_stop) {
            if (record->status_is_failure) {
                ++failed_calls;
            } else if (!record->has_status) {
                ++status_unknown_calls;
            }
        }
        if (record->has_endpoint_registration) {
            ++linked_endpoints;
        }
        if (record->endpoint_match_ambiguous) {
            ++ambiguous_endpoints;
        }
        if (record->has_com_operation) {
            ++linked_com_operations;
            if (record->location == COMTRACE_RPC_LOCATION_NETWORK) {
                ++network_rpc_com_links;
            } else if (record->location == COMTRACE_RPC_LOCATION_LOCAL) {
                ++local_rpc_com_links;
            }
        }
        if (record->com_operation_match_ambiguous) {
            ++ambiguous_com_operations;
        }
    }

    wprintf(L"  RPC timeline records: %llu\n", (unsigned long long)count);
    wprintf(L"  Matched RPC calls: %llu\n", (unsigned long long)matched);
    wprintf(L"  Matched by ActivityId: %llu\n", (unsigned long long)matched_by_activity_id);
    wprintf(L"  Matched by RelatedActivityId: %llu\n", (unsigned long long)matched_by_related_activity_id);
    wprintf(L"  Matched by process/thread/operation: %llu\n", (unsigned long long)matched_by_process_thread);
    wprintf(L"  Incomplete RPC starts: %llu\n", (unsigned long long)incomplete_starts);
    wprintf(L"  Unmatched RPC stops: %llu\n", (unsigned long long)context->rpc_timeline.unmatched_stops);
    wprintf(L"  RPC events without ActivityId: %llu\n", (unsigned long long)context->rpc_timeline.missing_activity_ids);
    wprintf(L"  Correlated client/server calls: %llu\n",
        (unsigned long long)context->rpc_timeline.correlated_client_server_calls);
    wprintf(L"  Correlated by endpoint/time: %llu\n",
        (unsigned long long)correlated_by_endpoint_time);
    wprintf(L"  Ambiguous client/server candidates: %llu\n",
        (unsigned long long)context->rpc_timeline.ambiguous_client_server_calls);
    wprintf(L"  Failed RPC calls: %llu\n", (unsigned long long)failed_calls);
    wprintf(L"  RPC calls without status: %llu\n", (unsigned long long)status_unknown_calls);
    wprintf(L"  Invalid duration timestamp orders: %llu\n",
        (unsigned long long)context->rpc_timeline.invalid_duration_orders);
    wprintf(L"  Linked RPCSS endpoints: %llu\n", (unsigned long long)linked_endpoints);
    wprintf(L"  Ambiguous RPCSS endpoint links: %llu\n", (unsigned long long)ambiguous_endpoints);
    wprintf(L"  Linked COM operations: %llu\n", (unsigned long long)linked_com_operations);
    wprintf(L"  Ambiguous COM operation links: %llu\n", (unsigned long long)ambiguous_com_operations);
    wprintf(L"  Network RPC-to-COM links (DCOM candidates): %llu\n",
        (unsigned long long)network_rpc_com_links);
    wprintf(L"  Local RPC-to-COM links: %llu\n",
        (unsigned long long)local_rpc_com_links);
    wprintf(L"  Ambiguous RPC stop matches: %llu\n",
        (unsigned long long)context->rpc_timeline.ambiguous_stops);

    for (index = 0U; index < count && index < 100U; ++index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record =
            comtrace_rpc_timeline_get(&context->rpc_timeline, index);

        if (record == NULL) {
            continue;
        }

        wprintf(
            L"  rpc_timeline operation=%ls role=%ls location=%ls pid=%lu tid=%lu",
            record->operation,
            rpc_role_name(record->role),
            rpc_location_name(record->location),
            (unsigned long)record->process_id,
            (unsigned long)record->thread_id
        );
        if (record->has_stop &&
            (record->stop_process_id != record->process_id ||
             record->stop_thread_id != record->thread_id)) {
            wprintf(
                L" stop_pid=%lu stop_tid=%lu",
                (unsigned long)record->stop_process_id,
                (unsigned long)record->stop_thread_id
            );
        }
        if (record->has_start) {
            wprintf(L" start_ticks=%llu", (unsigned long long)record->start_timestamp);
        }
        if (record->has_stop) {
            wprintf(L" stop_ticks=%llu", (unsigned long long)record->stop_timestamp);
        }
        if (record->has_duration) {
            wprintf(L" duration_ticks=%llu", (unsigned long long)record->duration_ticks);
            if (context->trace_frequency != 0ULL) {
                wprintf(L" duration_ms=%.3f",
                    (double)record->duration_ticks * 1000.0 /
                    (double)context->trace_frequency);
            }
        }
        if (record->invalid_duration_order) {
            wprintf(L" duration=invalid_timestamp_order");
        }
        if (record->has_status) {
            wprintf(L" status=0x%08lX outcome=%ls",
                (unsigned long)record->status,
                rpc_record_outcome(record));
        } else {
            wprintf(L" outcome=%ls", rpc_record_outcome(record));
        }
        if (record->has_interface_uuid) {
            wprintf(L" interface_uuid=");
            comtrace_etl_print_guid(&record->interface_uuid);
        }
        if (record->has_procedure_number) {
            wprintf(L" proc_num=%lu", (unsigned long)record->procedure_number);
        }
        if (record->protocol[0] != L'\0') {
            wprintf(L" protocol=%ls", record->protocol);
        }
        if (record->network_address[0] != L'\0') {
            wprintf(L" network_address=%ls", record->network_address);
        }
        if (record->endpoint[0] != L'\0') {
            wprintf(L" endpoint=%ls", record->endpoint);
        }
        if (record->has_correlated_record &&
            record->correlated_record_index < context->rpc_timeline.record_count) {
            const COMTRACE_RPC_TIMELINE_RECORD *peer =
                &context->rpc_timeline.records[record->correlated_record_index];
            wprintf(
                L" peer_role=%ls peer_pid=%lu peer_tid=%lu correlation=%ls",
                rpc_role_name(peer->role),
                (unsigned long)peer->process_id,
                (unsigned long)peer->thread_id,
                rpc_correlation_name(record->correlation_type)
            );
        }
        if (record->has_endpoint_registration) {
            wprintf(L" rpcss_endpoint_record=%llu",
                (unsigned long long)record->endpoint_record_index);
        } else if (record->endpoint_match_ambiguous) {
            wprintf(L" rpcss_endpoint_match=ambiguous");
        }
        if (record->has_com_operation &&
            record->com_operation_index < context->timeline.record_count) {
            const COMTRACE_TIMELINE_RECORD *com_record =
                &context->timeline.records[record->com_operation_index];
            wprintf(L" com_operation=%ls", com_record->operation);
            if (com_record->has_object_identity &&
                com_record->object_identity.has_iid) {
                wprintf(L" com_iid=");
                comtrace_etl_print_guid(&com_record->object_identity.iid);
            }
            if (com_record->has_object_identity &&
                com_record->object_identity.has_oid) {
                wprintf(L" com_oid=0x%llx",
                    (unsigned long long)com_record->object_identity.oid);
            }
        } else if (record->com_operation_match_ambiguous) {
            wprintf(L" com_operation_match=ambiguous");
        }
        if (record->has_activity_id) {
            wprintf(L" activity_id=");
            comtrace_etl_print_guid(&record->activity_id);
        }
        if (record->has_related_activity_id) {
            wprintf(L" related_activity_id=");
            comtrace_etl_print_guid(&record->related_activity_id);
        }
        wprintf(L" match=%ls\n", rpc_timeline_match_name(record->match_type));
    }

    if (count > 100U) {
        wprintf(L"  timeline_display_limit=100 remaining=%llu\n",
            (unsigned long long)(count - 100U));
    }
}

void comtrace_etl_print_com_timeline_summary(const ETL_INSPECT_CONTEXT *context)
{
    size_t count;
    size_t index;
    ULONGLONG matched = 0ULL;
    ULONGLONG matched_by_call_trace_id = 0ULL;
    ULONGLONG matched_by_activity_id = 0ULL;
    ULONGLONG matched_by_related_activity_id = 0ULL;
    ULONGLONG matched_by_process_thread = 0ULL;
    ULONGLONG incomplete_starts = 0ULL;
    ULONGLONG unmatched_stops = 0ULL;
    ULONGLONG failed_operations = 0ULL;

    if (context == NULL) {
        return;
    }

    count = comtrace_timeline_count(&context->timeline);

    for (index = 0U; index < count; ++index) {
        const COMTRACE_TIMELINE_RECORD *record =
            comtrace_timeline_get(&context->timeline, index);

        if (record == NULL) {
            continue;
        }

        if (record->has_start && record->has_stop) {
            ++matched;
            if (record->match_type == COMTRACE_TIMELINE_MATCH_CALL_TRACE_ID) {
                ++matched_by_call_trace_id;
            } else if (record->match_type == COMTRACE_TIMELINE_MATCH_ACTIVITY_ID) {
                ++matched_by_activity_id;
            } else if (record->match_type == COMTRACE_TIMELINE_MATCH_PROCESS_THREAD) {
                ++matched_by_process_thread;
            }
        } else if (record->has_start) {
            ++incomplete_starts;
        } else if (record->has_stop) {
            ++unmatched_stops;
        }

        if (record->has_stop && record->has_hresult && record->hresult < 0) {
            ++failed_operations;
        }
    }

    wprintf(L"\nCOM timeline summary\n");
    wprintf(L"Operations tracked: %llu\n", (unsigned long long)count);
    wprintf(L"Matched start/stop: %llu\n", (unsigned long long)matched);
    wprintf(
        L"Matched by CallTraceId: %llu\n",
        (unsigned long long)matched_by_call_trace_id
    );
    wprintf(
        L"Matched by ActivityId: %llu\n",
        (unsigned long long)matched_by_activity_id
    );
    wprintf(
        L"Matched by RelatedActivityId: %llu\n",
        (unsigned long long)matched_by_related_activity_id
    );
    wprintf(
        L"Matched by process/thread/operation: %llu\n",
        (unsigned long long)matched_by_process_thread
    );
    wprintf(L"Incomplete starts: %llu\n", (unsigned long long)incomplete_starts);
    wprintf(L"Unmatched stops: %llu\n", (unsigned long long)unmatched_stops);
    wprintf(
        L"Missing CallTraceId: %llu\n",
        (unsigned long long)context->timeline.missing_call_trace_ids
    );
    wprintf(
        L"Missing ActivityId: %llu\n",
        (unsigned long long)context->timeline.missing_activity_ids
    );
    wprintf(L"Failed operations: %llu\n", (unsigned long long)failed_operations);

    for (index = 0U; index < count && index < 100U; ++index) {
        const COMTRACE_TIMELINE_RECORD *record =
            comtrace_timeline_get(&context->timeline, index);

        if (record == NULL) {
            continue;
        }

        wprintf(
            L"  sequence=%llu operation=%ls pid=%lu tid=%lu",
            (unsigned long long)(index + 1U),
            record->operation,
            (unsigned long)record->process_id,
            (unsigned long)record->thread_id
        );

        if (record->has_start && record->has_stop) {
            wprintf(
                L" match=%ls",
                com_timeline_match_name(record->match_type)
            );
        }

        if (record->has_call_trace_id) {
            wprintf(L" call_trace_id=0x%llx", (unsigned long long)record->call_trace_id);
        }

        if (record->has_start) {
            wprintf(L" start=%llu", (unsigned long long)record->start_timestamp);
        }
        if (record->has_stop) {
            wprintf(L" stop=%llu", (unsigned long long)record->stop_timestamp);
        }
        if (record->has_duration) {
            if (context->trace_frequency != 0ULL) {
                double duration_ms =
                    1000.0 * (double)record->duration_ticks /
                    (double)context->trace_frequency;
                wprintf(L" duration_ms=%.3f", duration_ms);
            } else {
                wprintf(L" duration_ticks=%llu", (unsigned long long)record->duration_ticks);
            }
        }
        if (record->has_hresult) {
            wprintf(
                L" hresult=0x%08lx result=%ls",
                (unsigned long)record->hresult,
                record->hresult < 0 ? L"failed" : L"succeeded"
            );
        }
        if (record->has_object_identity) {
            if (record->object_identity.has_clsid) {
                wprintf(L" clsid=");
                comtrace_etl_print_guid(&record->object_identity.clsid);
            }
            if (record->object_identity.has_iid) {
                wprintf(L" iid=");
                comtrace_etl_print_guid(&record->object_identity.iid);
            }
            if (record->object_identity.has_ipid) {
                wprintf(L" ipid=");
                comtrace_etl_print_guid(&record->object_identity.ipid);
            }
            if (record->object_identity.has_oid) {
                wprintf(L" oid=0x%llx", (unsigned long long)record->object_identity.oid);
            }
        }
        if (record->has_activity_ids) {
            if (record->activity_ids.has_activity_id) {
                wprintf(L" activity_id=");
                comtrace_etl_print_guid(&record->activity_ids.activity_id);
            }
            if (record->activity_ids.has_related_activity_id) {
                wprintf(L" related_activity_id=");
                comtrace_etl_print_guid(&record->activity_ids.related_activity_id);
            }
        }
        wprintf(L"\n");
    }

    if (count > 100U) {
        wprintf(L"  timeline_display_limit=100 remaining=%llu\n", (unsigned long long)(count - 100U));
    }
}

void comtrace_etl_add_ole_timeline_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
)
{
    const wchar_t *operation = NULL;
    const wchar_t *phase = NULL;
    COMTRACE_ACTIVITY_IDS activity_ids;
    COMTRACE_OLE_TIMELINE_EVENT timeline_event;

    if (context == NULL || event_record == NULL ||
        !comtrace_classify_ole_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &operation,
            &phase)) {
        return;
    }

    ZeroMemory(&timeline_event, sizeof(timeline_event));
    ZeroMemory(&activity_ids, sizeof(activity_ids));

    if (comtrace_extract_activity_ids(event_record, &activity_ids) !=
        COMTRACE_IDENTITY_SUCCESS) {
        timeline_event.activity_ids = NULL;
    } else {
        timeline_event.activity_ids = &activity_ids;
    }

    timeline_event.operation = operation;
    timeline_event.phase = wcscmp(phase, L"Start") == 0
        ? COMTRACE_OLE_TIMELINE_PHASE_START
        : COMTRACE_OLE_TIMELINE_PHASE_STOP;
    timeline_event.process_id = event_record->EventHeader.ProcessId;
    timeline_event.thread_id = event_record->EventHeader.ThreadId;
    timeline_event.timestamp = (ULONGLONG)event_record->EventHeader.TimeStamp.QuadPart;

    if (comtrace_ole_timeline_add_event(
            &context->ole_timeline,
            &timeline_event
        ) != COMTRACE_OLE_TIMELINE_SUCCESS) {
        context->ole_timeline_status =
            COMTRACE_OLE_TIMELINE_ALLOCATION_FAILED;
    }
}

void comtrace_etl_add_dde_timeline_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
)
{
    wchar_t event_name[128];
    wchar_t role_name[32];
    wchar_t item[256];
    wchar_t service[256];
    wchar_t topic[256];
    COMTRACE_DDE_EVENT_TYPE event_type;
    COMTRACE_DDE_TIMELINE_EVENT timeline_event;
    COMTRACE_DDE_TIMELINE_STATUS timeline_status;
    BOOL boolean_value;

    if (context == NULL ||
        event_record == NULL ||
        !comtrace_is_dde_provider(&event_record->EventHeader.ProviderId) ||
        !comtrace_etl_get_tracelogging_event_name(
            event_record,
            event_name,
            sizeof(event_name) / sizeof(event_name[0])
        ) ||
        !comtrace_classify_dde_event(
            &event_record->EventHeader.ProviderId,
            event_name,
            &event_type
        )) {
        return;
    }

    ZeroMemory(&timeline_event, sizeof(timeline_event));
    ZeroMemory(role_name, sizeof(role_name));
    ZeroMemory(item, sizeof(item));
    ZeroMemory(service, sizeof(service));
    ZeroMemory(topic, sizeof(topic));

    if (comtrace_extract_uint64_property(
            event_record,
            L"ConversationId",
            &timeline_event.conversation_id
        ) != COMTRACE_IDENTITY_SUCCESS ||
        timeline_event.conversation_id == 0ULL) {
        return;
    }

    timeline_event.process_id = event_record->EventHeader.ProcessId;
    timeline_event.thread_id = event_record->EventHeader.ThreadId;
    timeline_event.timestamp =
        (ULONGLONG)event_record->EventHeader.TimeStamp.QuadPart;

    if (comtrace_extract_uint64_property(
            event_record,
            L"ConversationCorrelationId",
            &timeline_event.conversation_correlation_id
        ) != COMTRACE_IDENTITY_SUCCESS) {
        (void)comtrace_extract_uint64_property(
            event_record,
            L"CorrelationId",
            &timeline_event.conversation_correlation_id
        );
    }

    switch (event_type) {
    case COMTRACE_DDE_EVENT_CONVERSATION_OPENED:
        timeline_event.type = COMTRACE_DDE_TIMELINE_CONVERSATION_OPENED;
        (void)comtrace_extract_uint32_property(
            event_record,
            L"DdeInstanceId",
            &timeline_event.dde_instance_id
        );
        if (comtrace_extract_string_property(
                event_record,
                L"Role",
                role_name,
                sizeof(role_name) / sizeof(role_name[0])
            ) == COMTRACE_IDENTITY_SUCCESS &&
            wcscmp(role_name, L"client") == 0) {
            timeline_event.role = COMTRACE_DDE_ROLE_CLIENT;
        } else {
            timeline_event.role = COMTRACE_DDE_ROLE_SERVER;
        }
        (void)comtrace_extract_string_property(
            event_record,
            L"Service",
            service,
            sizeof(service) / sizeof(service[0])
        );
        (void)comtrace_extract_string_property(
            event_record,
            L"Topic",
            topic,
            sizeof(topic) / sizeof(topic[0])
        );
        timeline_event.service = service;
        timeline_event.topic = topic;
        break;

    case COMTRACE_DDE_EVENT_CONVERSATION_CLOSED:
        timeline_event.type = COMTRACE_DDE_TIMELINE_CONVERSATION_CLOSED;
        (void)comtrace_extract_uint32_property(
            event_record,
            L"Result",
            &timeline_event.result
        );
        break;

    case COMTRACE_DDE_EVENT_TRANSACTION_STARTED:
        timeline_event.type = COMTRACE_DDE_TIMELINE_TRANSACTION_STARTED;
        if (comtrace_extract_uint64_property(
                event_record,
                L"TransactionInstanceId",
                &timeline_event.transaction_instance_id
            ) != COMTRACE_IDENTITY_SUCCESS ||
            timeline_event.transaction_instance_id == 0ULL) {
            return;
        }
        (void)comtrace_extract_uint64_property(
            event_record,
            L"TransactionCorrelationId",
            &timeline_event.transaction_correlation_id
        );
        if (comtrace_extract_boolean_property(
                event_record,
                L"IsClient",
                &boolean_value
            ) != COMTRACE_IDENTITY_SUCCESS) {
            return;
        }
        timeline_event.role = boolean_value
            ? COMTRACE_DDE_ROLE_CLIENT
            : COMTRACE_DDE_ROLE_SERVER;
        (void)comtrace_extract_uint32_property(
            event_record,
            L"DdeTransactionId",
            &timeline_event.dde_transaction_id
        );
        (void)comtrace_extract_uint32_property(
            event_record,
            L"TransactionType",
            &timeline_event.transaction_type
        );
        (void)comtrace_extract_uint32_property(
            event_record,
            L"Format",
            &timeline_event.format
        );
        (void)comtrace_extract_boolean_property(
            event_record,
            L"Asynchronous",
            &timeline_event.asynchronous
        );
        (void)comtrace_extract_string_property(
            event_record,
            L"Item",
            item,
            sizeof(item) / sizeof(item[0])
        );
        timeline_event.item = item;
        break;

    case COMTRACE_DDE_EVENT_TRANSACTION_COMPLETED:
        timeline_event.type = COMTRACE_DDE_TIMELINE_TRANSACTION_COMPLETED;
        if (comtrace_extract_uint64_property(
                event_record,
                L"TransactionInstanceId",
                &timeline_event.transaction_instance_id
            ) != COMTRACE_IDENTITY_SUCCESS ||
            timeline_event.transaction_instance_id == 0ULL) {
            return;
        }
        (void)comtrace_extract_uint64_property(
            event_record,
            L"TransactionCorrelationId",
            &timeline_event.transaction_correlation_id
        );
        if (comtrace_extract_boolean_property(
                event_record,
                L"IsClient",
                &boolean_value
            ) == COMTRACE_IDENTITY_SUCCESS) {
            timeline_event.role = boolean_value
                ? COMTRACE_DDE_ROLE_CLIENT
                : COMTRACE_DDE_ROLE_SERVER;
        }
        (void)comtrace_extract_uint32_property(
            event_record,
            L"DdeTransactionId",
            &timeline_event.dde_transaction_id
        );
        (void)comtrace_extract_uint32_property(
            event_record,
            L"TransactionType",
            &timeline_event.transaction_type
        );
        (void)comtrace_extract_uint32_property(
            event_record,
            L"Format",
            &timeline_event.format
        );
        (void)comtrace_extract_string_property(
            event_record,
            L"Item",
            item,
            sizeof(item) / sizeof(item[0])
        );
        timeline_event.item = item;
        (void)comtrace_extract_uint32_property(
            event_record,
            L"Result",
            &timeline_event.result
        );
        (void)comtrace_extract_uint32_property(
            event_record,
            L"DataSize",
            &timeline_event.data_size
        );
        (void)comtrace_extract_boolean_property(
            event_record,
            L"Succeeded",
            &timeline_event.succeeded
        );
        break;

    case COMTRACE_DDE_EVENT_CALLBACK_RECEIVED:
        timeline_event.type = COMTRACE_DDE_TIMELINE_CALLBACK_RECEIVED;
        (void)comtrace_extract_uint64_property(
            event_record,
            L"TransactionCorrelationId",
            &timeline_event.transaction_correlation_id
        );
        if (comtrace_extract_boolean_property(
                event_record,
                L"IsServerCallback",
                &boolean_value
            ) != COMTRACE_IDENTITY_SUCCESS) {
            return;
        }
        timeline_event.role = boolean_value
            ? COMTRACE_DDE_ROLE_SERVER
            : COMTRACE_DDE_ROLE_CLIENT;
        (void)comtrace_extract_uint32_property(
            event_record,
            L"TransactionType",
            &timeline_event.transaction_type
        );
        (void)comtrace_extract_uint32_property(
            event_record,
            L"Format",
            &timeline_event.format
        );
        (void)comtrace_extract_uint32_property(
            event_record,
            L"DataSize",
            &timeline_event.data_size
        );
        (void)comtrace_extract_string_property(
            event_record,
            L"Item",
            item,
            sizeof(item) / sizeof(item[0])
        );
        timeline_event.item = item;
        break;

    default:
        return;
    }

    timeline_status = comtrace_dde_timeline_add_event(
        &context->dde_timeline,
        &timeline_event
    );
    if (timeline_status != COMTRACE_DDE_TIMELINE_SUCCESS) {
        fwprintf(
            stderr,
            L"DDE event rejected: type=%u pid=%lu conversation=%llu transaction=%llu role=%u service=%ls topic=%ls item=%ls status=%u\\n",
            (unsigned int)timeline_event.type,
            (unsigned long)timeline_event.process_id,
            (unsigned long long)timeline_event.conversation_id,
            (unsigned long long)timeline_event.transaction_instance_id,
            (unsigned int)timeline_event.role,
            timeline_event.service,
            timeline_event.topic,
            timeline_event.item,
            (unsigned int)timeline_status
        );
        if (context->dde_timeline_status == COMTRACE_DDE_TIMELINE_SUCCESS) {
            context->dde_timeline_status = timeline_status;
        }
    }
}

static const wchar_t *ole_timeline_match_name(
    COMTRACE_OLE_TIMELINE_MATCH_TYPE match_type
)
{
    switch (match_type) {
    case COMTRACE_OLE_TIMELINE_MATCH_ACTIVITY_ID:
        return L"ActivityId";
    case COMTRACE_OLE_TIMELINE_MATCH_RELATED_ACTIVITY_ID:
        return L"RelatedActivityId";
    case COMTRACE_OLE_TIMELINE_MATCH_PROCESS_THREAD:
        return L"process_thread_operation";
    default:
        return L"none";
    }
}

void comtrace_etl_print_ole_timeline_summary(
    const ETL_INSPECT_CONTEXT *context
)
{
    size_t count;
    size_t index;
    ULONGLONG matched = 0ULL;
    ULONGLONG matched_by_activity_id = 0ULL;
    ULONGLONG matched_by_related_activity_id = 0ULL;
    ULONGLONG matched_by_process_thread = 0ULL;
    ULONGLONG incomplete = 0ULL;
    ULONGLONG unmatched = 0ULL;
    ULONGLONG clipboard_events = 0ULL;
    ULONGLONG drag_drop_events = 0ULL;
    ULONGLONG invalid_duration_orders = 0ULL;
    ULONGLONG clipboard_get = 0ULL;
    ULONGLONG clipboard_set = 0ULL;
    ULONGLONG clipboard_flush = 0ULL;
    ULONGLONG clipboard_current = 0ULL;
    ULONGLONG drag_drop_invocations = 0ULL;
    ULONGLONG drag_drop_registration = 0ULL;

    if (context == NULL) {
        return;
    }

    count = comtrace_ole_timeline_count(&context->ole_timeline);

    for (index = 0U; index < count; ++index) {
        const COMTRACE_OLE_TIMELINE_RECORD *record =
            comtrace_ole_timeline_get(&context->ole_timeline, index);

        if (record == NULL) {
            continue;
        }

        if (record->has_start && record->has_stop) {
            ++matched;
            if (record->match_type == COMTRACE_OLE_TIMELINE_MATCH_ACTIVITY_ID) {
                ++matched_by_activity_id;
            } else if (record->match_type == COMTRACE_OLE_TIMELINE_MATCH_RELATED_ACTIVITY_ID) {
                ++matched_by_related_activity_id;
            } else if (record->match_type == COMTRACE_OLE_TIMELINE_MATCH_PROCESS_THREAD) {
                ++matched_by_process_thread;
            }
        } else if (record->has_start) {
            ++incomplete;
        } else if (record->has_stop) {
            ++unmatched;
        }

        if (record->invalid_duration_order) {
            ++invalid_duration_orders;
        }

        if (wcscmp(record->operation, L"OLE_Clipboard_GetClipboard") == 0) {
            ++clipboard_get;
        } else if (wcscmp(record->operation, L"OLE_Clipboard_SetClipboard") == 0) {
            ++clipboard_set;
        } else if (wcscmp(record->operation, L"OLE_Clipboard_Flush") == 0) {
            ++clipboard_flush;
        } else if (wcscmp(record->operation, L"OLE_Clipboard_IsCurrentClipboard") == 0) {
            ++clipboard_current;
        } else if (wcscmp(record->operation, L"OLE_DragDrop_DoDragDrop") == 0) {
            ++drag_drop_invocations;
        } else if (wcscmp(record->operation, L"OLE_DragDrop_Register") == 0 ||
                   wcscmp(record->operation, L"OLE_DragDrop_Unregister") == 0) {
            ++drag_drop_registration;
        }

        if (wcsncmp(record->operation, L"OLE_Clipboard_", 14U) == 0) {
            ++clipboard_events;
        } else if (wcsncmp(record->operation, L"OLE_DragDrop_", 13U) == 0) {
            ++drag_drop_events;
        }
    }

    wprintf(L"\nOLE timeline summary\n");
    wprintf(L"Operations tracked: %llu\n", (unsigned long long)count);
    wprintf(L"Clipboard operations: %llu\n", (unsigned long long)clipboard_events);
    wprintf(L"Drag and Drop operations: %llu\n", (unsigned long long)drag_drop_events);
    wprintf(L"Clipboard GetClipboard: %llu\n", (unsigned long long)clipboard_get);
    wprintf(L"Clipboard SetClipboard: %llu\n", (unsigned long long)clipboard_set);
    wprintf(L"Clipboard Flush: %llu\n", (unsigned long long)clipboard_flush);
    wprintf(L"Clipboard IsCurrentClipboard: %llu\n", (unsigned long long)clipboard_current);
    wprintf(L"DoDragDrop invocations: %llu\n", (unsigned long long)drag_drop_invocations);
    wprintf(L"Drag-drop registration operations: %llu\n", (unsigned long long)drag_drop_registration);
    wprintf(L"Matched start/stop: %llu\n", (unsigned long long)matched);
    wprintf(
        L"Matched by ActivityId: %llu\n",
        (unsigned long long)matched_by_activity_id
    );
    wprintf(
        L"Matched by RelatedActivityId: %llu\n",
        (unsigned long long)matched_by_related_activity_id
    );
    wprintf(
        L"Matched by process/thread/operation: %llu\n",
        (unsigned long long)matched_by_process_thread
    );
    wprintf(L"Incomplete starts: %llu\n", (unsigned long long)incomplete);
    wprintf(L"Unmatched stops: %llu\n", (unsigned long long)unmatched);
    wprintf(
        L"Ambiguous stops: %llu\n",
        (unsigned long long)context->ole_timeline.ambiguous_stops
    );
    wprintf(
        L"Activity sequences: %llu\n",
        (unsigned long long)comtrace_ole_timeline_sequence_count(&context->ole_timeline)
    );
    wprintf(
        L"Missing ActivityId: %llu\n",
        (unsigned long long)context->ole_timeline.missing_activity_ids
    );
    wprintf(
        L"Invalid duration timestamp orders: %llu\n",
        (unsigned long long)invalid_duration_orders
    );

    for (index = 0U; index < count && index < 100U; ++index) {
        const COMTRACE_OLE_TIMELINE_RECORD *record =
            comtrace_ole_timeline_get(&context->ole_timeline, index);

        if (record == NULL) {
            continue;
        }

        wprintf(
            L"  operation=%ls pid=%lu tid=%lu",
            record->operation,
            (unsigned long)record->process_id,
            (unsigned long)record->thread_id
        );

        if (record->has_stop &&
            (record->stop_process_id != record->process_id ||
             record->stop_thread_id != record->thread_id)) {
            wprintf(
                L" stop_pid=%lu stop_tid=%lu",
                (unsigned long)record->stop_process_id,
                (unsigned long)record->stop_thread_id
            );
        }

        if (record->has_start && record->has_stop) {
            wprintf(
                L" match=%ls",
                ole_timeline_match_name(record->match_type)
            );
        }

        if (record->has_start) {
            wprintf(L" start=%llu", (unsigned long long)record->start_timestamp);
        }
        if (record->has_stop) {
            wprintf(L" stop=%llu", (unsigned long long)record->stop_timestamp);
        }
        if (record->invalid_duration_order) {
            wprintf(L" duration_order=invalid");
        }
        if (record->ambiguous_match) {
            wprintf(L" match=ambiguous");
        }
        if (record->has_duration) {
            if (context->trace_frequency != 0ULL) {
                double duration_ms =
                    1000.0 * (double)record->duration_ticks /
                    (double)context->trace_frequency;
                wprintf(L" duration_ms=%.3f", duration_ms);
            } else {
                wprintf(L" duration_ticks=%llu", (unsigned long long)record->duration_ticks);
            }
        }
        if (record->has_activity_id) {
            wprintf(L" activity_id=");
            comtrace_etl_print_guid(&record->activity_id);
        }
        if (record->has_related_activity_id) {
            wprintf(L" related_activity_id=");
            comtrace_etl_print_guid(&record->related_activity_id);
        }
        wprintf(L"\n");
    }

    if (count > 100U) {
        wprintf(L"  ole_timeline_display_limit=100 remaining=%llu\n", (unsigned long long)(count - 100U));
    }
}

void comtrace_etl_print_dde_timeline_summary(
    const ETL_INSPECT_CONTEXT *context
)
{
    size_t count;
    size_t index;
    ULONGLONG conversations = 0ULL;
    ULONGLONG transactions = 0ULL;
    ULONGLONG callbacks = 0ULL;
    ULONGLONG completed = 0ULL;
    ULONGLONG incomplete = 0ULL;

    if (context == NULL) {
        return;
    }

    count = comtrace_dde_timeline_count(&context->dde_timeline);
    for (index = 0U; index < count; ++index) {
        const COMTRACE_DDE_TIMELINE_RECORD *record =
            comtrace_dde_timeline_get(&context->dde_timeline, index);

        if (record == NULL) {
            continue;
        }
        if (record->has_opened || record->has_closed) {
            ++conversations;
        }
        if (record->has_start) {
            ++transactions;
            if (record->has_completion) {
                ++completed;
            } else {
                ++incomplete;
            }
        }
        if (record->has_callback) {
            ++callbacks;
        }
    }

    wprintf(L"\nDDE timeline summary\n");
    wprintf(L"Conversation records: %llu\n", (unsigned long long)conversations);
    wprintf(L"Transactions started: %llu\n", (unsigned long long)transactions);
    wprintf(L"Transactions completed: %llu\n", (unsigned long long)completed);
    wprintf(L"Incomplete transactions: %llu\n", (unsigned long long)incomplete);
    wprintf(L"Server/client callbacks: %llu\n", (unsigned long long)callbacks);
    wprintf(
        L"Correlated client/server exchanges: %llu\n",
        (unsigned long long)comtrace_dde_timeline_exchange_count(&context->dde_timeline)
    );
    wprintf(
        L"Unmatched completions: %llu\n",
        (unsigned long long)context->dde_timeline.unmatched_completions
    );
    wprintf(
        L"Ambiguous completion matches: %llu\n",
        (unsigned long long)context->dde_timeline.ambiguous_completions
    );
    wprintf(
        L"Unmatched conversation closes: %llu\n",
        (unsigned long long)context->dde_timeline.unmatched_closes
    );
    wprintf(
        L"Ambiguous conversation closes: %llu\n",
        (unsigned long long)context->dde_timeline.ambiguous_closes
    );
    wprintf(
        L"Invalid duration timestamp orders: %llu\n",
        (unsigned long long)context->dde_timeline.invalid_duration_orders
    );
    wprintf(
        L"Transaction metadata mismatches: %llu\n",
        (unsigned long long)context->dde_timeline.metadata_mismatches
    );
    wprintf(
        L"Missing transaction correlation IDs: %llu\n",
        (unsigned long long)context->dde_timeline.missing_transaction_correlation_ids
    );
    wprintf(
        L"Ambiguous cross-process correlations: %llu\n",
        (unsigned long long)context->dde_timeline.ambiguous_correlations
    );

    for (index = 0U; index < count && index < 100U; ++index) {
        const COMTRACE_DDE_TIMELINE_RECORD *record =
            comtrace_dde_timeline_get(&context->dde_timeline, index);

        if (record == NULL) {
            continue;
        }

        wprintf(
            L"  pid=%lu tid=%lu conversation=%llu",
            (unsigned long)record->process_id,
            (unsigned long)record->thread_id,
            (unsigned long long)record->conversation_id
        );
        if (record->dde_instance_id != 0U) {
            wprintf(L" dde_instance=%lu", (unsigned long)record->dde_instance_id);
        }
        if (record->has_opened) {
            wprintf(L" opened=%llu", (unsigned long long)record->opened_timestamp);
        }
        if (record->has_closed) {
            wprintf(L" closed=%llu result=%lu",
                (unsigned long long)record->closed_timestamp,
                (unsigned long)record->close_result);
        }
        if (record->has_start) {
            wprintf(
                L" transaction=%llu start=%llu role=%ls type=0x%lx format=%lu item=%ls",
                (unsigned long long)record->transaction_instance_id,
                (unsigned long long)record->start_timestamp,
                record->role == COMTRACE_DDE_ROLE_CLIENT ? L"client" : L"server",
                (unsigned long)record->transaction_type,
                (unsigned long)record->format,
                record->item
            );
        }
        if (record->has_completion) {
            wprintf(
                L" completion=%llu succeeded=%ls",
                (unsigned long long)record->completion_timestamp,
                record->succeeded ? L"true" : L"false"
            );
            if (record->has_duration) {
                wprintf(L" duration_ticks=%llu",
                    (unsigned long long)record->duration_ticks);
            }
            if (record->invalid_duration_order) {
                wprintf(L" duration_order=invalid");
            }
        }
        if (record->metadata_mismatch) {
            wprintf(L" metadata_mismatch=true");
        }
        if (record->has_callback) {
            wprintf(L" callback=%llu data_size=%lu",
                (unsigned long long)record->callback_timestamp,
                (unsigned long)record->data_size);
        }
        if (record->service[0] != L'\0' || record->topic[0] != L'\0') {
            wprintf(L" service=%ls topic=%ls", record->service, record->topic);
        }
        wprintf(L"\n");
    }

    if (count > 100U) {
        wprintf(L"  dde_timeline_display_limit=100 remaining=%llu\n",
            (unsigned long long)(count - 100U));
    }
}

