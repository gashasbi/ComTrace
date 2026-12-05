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
#include "etl_inspect.h"
#include "etl_inspect_internal.h"
#include "etl_lifecycle_internal.h"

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

#define MAX_SAMPLE_EVENTS 10000UL

int comtrace_etl_is_hex_output_type(USHORT out_type)
{
    return out_type == TDH_OUTTYPE_HEXINT8 ||
        out_type == TDH_OUTTYPE_HEXINT16 ||
        out_type == TDH_OUTTYPE_HEXINT32 ||
        out_type == TDH_OUTTYPE_HEXINT64 ||
        out_type == TDH_OUTTYPE_ERRORCODE ||
        out_type == TDH_OUTTYPE_WIN32ERROR ||
        out_type == TDH_OUTTYPE_HRESULT ||
        out_type == TDH_OUTTYPE_NTSTATUS ||
        out_type == TDH_OUTTYPE_CODE_POINTER;
}

static int format_binary_hex_text(
    const BYTE *value,
    ULONG value_size,
    wchar_t *text,
    size_t text_capacity
)
{
    static const wchar_t digits[] = L"0123456789abcdef";
    size_t index;

    if (value == NULL || text == NULL ||
        text_capacity < 5U ||
        (size_t)value_size > (text_capacity - 5U) / 2U) {
        return 0;
    }

    text[0] = L'h';
    text[1] = L'e';
    text[2] = L'x';
    text[3] = L':';

    for (index = 0U; index < (size_t)value_size; ++index) {
        text[4U + index * 2U] = digits[value[index] >> 4U];
        text[5U + index * 2U] = digits[value[index] & 0x0FU];
    }

    text[4U + (size_t)value_size * 2U] = L'\0';
    return 1;
}

int comtrace_etl_format_socket_address(
    const BYTE *value,
    ULONG value_size,
    wchar_t *text,
    size_t text_capacity
)
{
    ADDRESS_FAMILY family;

    if (value == NULL || text == NULL ||
        text_capacity == 0U ||
        value_size < sizeof(family)) {
        return 0;
    }

    CopyMemory(&family, value, sizeof(family));

    if (family == AF_INET) {
        SOCKADDR_IN address;
        wchar_t address_text[INET_ADDRSTRLEN];

        if (value_size < sizeof(address)) {
            return 0;
        }

        CopyMemory(&address, value, sizeof(address));
        if (InetNtopW(
                AF_INET,
                &address.sin_addr,
                address_text,
                _countof(address_text)) == NULL) {
            return 0;
        }

        return _snwprintf_s(
            text,
            text_capacity,
            _TRUNCATE,
            L"%ls:%u",
            address_text,
            (unsigned int)ntohs(address.sin_port)
        ) >= 0;
    }

    if (family == AF_INET6) {
        SOCKADDR_IN6 address;
        wchar_t address_text[INET6_ADDRSTRLEN];

        if (value_size < sizeof(address)) {
            return 0;
        }

        CopyMemory(&address, value, sizeof(address));
        if (InetNtopW(
                AF_INET6,
                &address.sin6_addr,
                address_text,
                _countof(address_text)) == NULL) {
            return 0;
        }

        if (address.sin6_scope_id != 0U) {
            return _snwprintf_s(
                text,
                text_capacity,
                _TRUNCATE,
                L"[%ls%%%lu]:%u",
                address_text,
                (unsigned long)address.sin6_scope_id,
                (unsigned int)ntohs(address.sin6_port)
            ) >= 0;
        }

        return _snwprintf_s(
            text,
            text_capacity,
            _TRUNCATE,
            L"[%ls]:%u",
            address_text,
            (unsigned int)ntohs(address.sin6_port)
        ) >= 0;
    }

    return format_binary_hex_text(value, value_size, text, text_capacity);
}

static int parse_sample_limit(const wchar_t *text, ULONG *limit)
{
    const wchar_t *cursor;
    wchar_t *end = NULL;
    unsigned long parsed;

    if (text == NULL || text[0] == L'\0' || limit == NULL) {
        return 0;
    }

    for (cursor = text; *cursor != L'\0'; ++cursor) {
        if (*cursor < L'0' || *cursor > L'9') {
            return 0;
        }
    }

    errno = 0;
    parsed = wcstoul(text, &end, 10);

    if (errno == ERANGE ||
        end == text ||
        end == NULL ||
        *end != L'\0' ||
        parsed < 1UL ||
        parsed > MAX_SAMPLE_EVENTS) {
        return 0;
    }

    *limit = (ULONG)parsed;
    return 1;
}

static void print_timestamp(const EVENT_RECORD *event_record)
{
    wprintf(
        L"%lld",
        (long long)event_record->EventHeader.TimeStamp.QuadPart
    );
}

static VOID WINAPI inspect_event_callback(PEVENT_RECORD event_record)
{
    ETL_INSPECT_CONTEXT *context;
    COMTRACE_EVENT_CATALOG_STATUS catalog_status;
    COMTRACE_EVENT_RECORD_STATUS record_status;
    COMTRACE_OWNED_EVENT_RECORD *owned_record = NULL;
    const EVENT_RECORD *owned_event;

    if (event_record == NULL || event_record->UserContext == NULL) {
        return;
    }

    context = (ETL_INSPECT_CONTEXT *)event_record->UserContext;
    ++context->total_events;
    if (!context->has_filters) {
        comtrace_etl_add_process_lifecycle_event(context, event_record);
        comtrace_etl_add_image_lifecycle_event(context, event_record);
    }

    if (!comtrace_etl_event_matches_filters(
            event_record,
            context->has_filters ? &context->filters : NULL,
            context->pointer_size
        )) {
        return;
    }

    ++context->matched_events;

    catalog_status = comtrace_event_catalog_add(
        &context->event_catalog,
        event_record
    );

    if (catalog_status != COMTRACE_EVENT_CATALOG_SUCCESS) {
        ++context->processing_failures;
        context->catalog_status = catalog_status;
    }

    if (!context->has_filters) {
        comtrace_etl_add_com_timeline_event(context, event_record);
        comtrace_etl_add_ole_timeline_event(context, event_record);
        comtrace_etl_add_rpc_timeline_event(context, event_record);
        comtrace_etl_add_rpcss_endpoint_event(context, event_record);
        comtrace_etl_add_dde_timeline_event(context, event_record);
        comtrace_etl_add_relationship_graph_event(context, event_record);
        comtrace_etl_add_lifetime_analysis_event(context, event_record);
    }

    if (context->analysis_json) {
        context->analysis_status = comtrace_analysis_add_raw_event_record(
            &context->analysis_document,
            event_record,
            "etl-source",
            context->total_events,
            context->trace_frequency,
            context->trace_clock_domain
        );
        if (context->analysis_status != COMTRACE_ANALYSIS_SUCCESS) {
            ++context->processing_failures;
        }
        return;
    }

    if (context->sampled_events >= context->sample_limit) {
        return;
    }

    record_status = comtrace_event_record_copy(
        event_record,
        &owned_record
    );

    if (record_status != COMTRACE_EVENT_RECORD_SUCCESS) {
        ++context->processing_failures;
        context->record_status = record_status;
        return;
    }

    owned_event = &owned_record->record;
    ++context->sampled_events;

    wprintf(
        L"sample=%lu time_ticks=",
        (unsigned long)context->sampled_events
    );
    print_timestamp(owned_event);

    wprintf(L" provider=");
    comtrace_etl_print_guid(&owned_event->EventHeader.ProviderId);

    wprintf(
        L" event_id=%u version=%u opcode=%u pid=%lu tid=%lu\n",
        (unsigned int)owned_event->EventHeader.EventDescriptor.Id,
        (unsigned int)owned_event->EventHeader.EventDescriptor.Version,
        (unsigned int)owned_event->EventHeader.EventDescriptor.Opcode,
        (unsigned long)owned_event->EventHeader.ProcessId,
        (unsigned long)owned_event->EventHeader.ThreadId
    );

    comtrace_etl_print_com_event_classification(owned_event);
    comtrace_etl_print_com_rundown_event_classification(owned_event);
    comtrace_etl_print_com_runtime_event_classification(owned_event);
    comtrace_etl_print_rpc_event_classification(owned_event);
    comtrace_etl_print_rpcss_event_classification(owned_event);
    comtrace_etl_print_com_lifetime_event_classification(owned_event);
    comtrace_etl_print_ole_event_classification(owned_event);
    comtrace_etl_print_event_properties(owned_event, context->pointer_size);

    comtrace_event_record_destroy(owned_record);
}
static void destroy_inspect_context(ETL_INSPECT_CONTEXT *context)
{
    if (context == NULL) {
        return;
    }

    comtrace_process_lifecycle_catalog_destroy(&context->process_lifecycle);
    comtrace_image_lifecycle_catalog_destroy(&context->image_lifecycle);
    comtrace_relationship_graph_destroy(&context->relationship_graph);
    comtrace_dde_timeline_destroy(&context->dde_timeline);
    comtrace_rpc_endpoint_catalog_destroy(&context->rpc_endpoint_catalog);
    comtrace_rpc_timeline_destroy(&context->rpc_timeline);
    comtrace_ole_timeline_destroy(&context->ole_timeline);
    comtrace_timeline_destroy(&context->timeline);
    comtrace_lifetime_analysis_destroy(&context->lifetime_analysis);
    comtrace_event_catalog_destroy(&context->event_catalog);
    if (context->analysis_document_initialized) {
        comtrace_analysis_document_destroy(&context->analysis_document);
    }
    free(context->analysis_source_path);
}

static int inspect_etl_internal(
    const wchar_t *etl_path,
    const wchar_t *limit_text,
    const COMTRACE_ETL_FILTERS *filters,
    BOOL analysis_json,
    const wchar_t *pe_image_path,
    DWORD process_id,
    ULONGLONG process_generation
)
{
    ETL_INSPECT_CONTEXT context;
    EVENT_TRACE_LOGFILEW logfile;
    TRACEHANDLE trace_handle;
    ULONG process_status;
    ULONG close_status;
    size_t index;
    size_t kind_count;
    DWORD attributes;
    int result = EXIT_FAILURE;

    ZeroMemory(&context, sizeof(context));
    context.analysis_json = analysis_json;
    context.analysis_status = COMTRACE_ANALYSIS_SUCCESS;

    if (etl_path == NULL || etl_path[0] == L'\0') {
        fwprintf(stderr, L"An ETL input path is required.\n");
        destroy_inspect_context(&context);
        return EXIT_FAILURE;
    }

    ZeroMemory(&logfile, sizeof(logfile));
    comtrace_event_catalog_init(&context.event_catalog);
    comtrace_timeline_init(&context.timeline);
    context.timeline_status = COMTRACE_TIMELINE_SUCCESS;
    comtrace_ole_timeline_init(&context.ole_timeline);
    context.ole_timeline_status = COMTRACE_OLE_TIMELINE_SUCCESS;
    comtrace_rpc_timeline_init(&context.rpc_timeline);
    context.rpc_timeline_status = COMTRACE_RPC_TIMELINE_SUCCESS;
    comtrace_rpc_endpoint_catalog_init(&context.rpc_endpoint_catalog);
    context.rpc_endpoint_status = COMTRACE_RPC_ENDPOINT_SUCCESS;
    comtrace_dde_timeline_init(&context.dde_timeline);
    context.dde_timeline_status = COMTRACE_DDE_TIMELINE_SUCCESS;
    comtrace_relationship_graph_init(&context.relationship_graph);
    context.graph_status = COMTRACE_GRAPH_SUCCESS;
    comtrace_process_lifecycle_catalog_init(&context.process_lifecycle);
    comtrace_image_lifecycle_catalog_init(&context.image_lifecycle);
    context.image_lifecycle_status = COMTRACE_IMAGE_LIFECYCLE_SUCCESS;
    comtrace_lifetime_analysis_init(&context.lifetime_analysis);
    context.lifetime_status = COMTRACE_LIFETIME_SUCCESS;

    if (context.analysis_json) {
        COMTRACE_ANALYSIS_SOURCE_INPUT source;
        FILETIME file_time;
        ULARGE_INTEGER timestamp;

        context.analysis_source_path = comtrace_etl_path_to_utf8(etl_path);
        if (context.analysis_source_path == NULL) {
            fwprintf(stderr, L"Could not convert ETL path to UTF-8.\n");
            destroy_inspect_context(&context);
            return EXIT_FAILURE;
        }
        comtrace_analysis_document_init(&context.analysis_document);
        context.analysis_document_initialized = TRUE;
        GetSystemTimeAsFileTime(&file_time);
        timestamp.LowPart = file_time.dwLowDateTime;
        timestamp.HighPart = file_time.dwHighDateTime;
        context.analysis_status = comtrace_analysis_document_set_metadata(
            &context.analysis_document, "etl-inspection", (long long)timestamp.QuadPart, "file_time");
        source.source_id = "etl-source";
        source.kind = "etl";
        source.locator = context.analysis_source_path;
        if (context.analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            context.analysis_status = comtrace_analysis_document_add_source(
                &context.analysis_document, &source);
        if (context.analysis_status != COMTRACE_ANALYSIS_SUCCESS) {
            fwprintf(stderr, L"Could not initialize ETL analysis document (status=%u).\n",
                (unsigned int)context.analysis_status);
            destroy_inspect_context(&context);
            return EXIT_FAILURE;
        }
    }

    if (filters != NULL) {
        context.has_filters = TRUE;
        context.filters = *filters;
        context.sample_limit = filters->sample_limit;
        if (context.sample_limit == 0U ||
            context.sample_limit > 10000UL ||
            (filters->com_only && filters->ole_only)) {
            fwprintf(stderr, L"Invalid ETL search filters.\n");
            destroy_inspect_context(&context);
        return EXIT_FAILURE;
        }
    } else if (!parse_sample_limit(limit_text, &context.sample_limit)) {
        fwprintf(
            stderr,
            L"Invalid max-events value. Use an integer from 1 to 10000.\n"
        );
        destroy_inspect_context(&context);
        return EXIT_FAILURE;
    }

    attributes = GetFileAttributesW(etl_path);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD error_code = GetLastError();
        fwprintf(
            stderr,
            L"Unable to access ETL input path. Win32 error: %lu\n",
            (unsigned long)error_code
        );
        destroy_inspect_context(&context);
        return EXIT_FAILURE;
    }

    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
        fwprintf(stderr, L"ETL input path is a directory.\n");
        destroy_inspect_context(&context);
        return EXIT_FAILURE;
    }

    logfile.LogFileName = (LPWSTR)etl_path;
    logfile.ProcessTraceMode =
        PROCESS_TRACE_MODE_EVENT_RECORD |
        PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    logfile.EventRecordCallback = inspect_event_callback;
    logfile.Context = &context;

    trace_handle = OpenTraceW(&logfile);

    if (trace_handle == INVALID_PROCESSTRACE_HANDLE) {
        fwprintf(
            stderr,
            L"OpenTraceW failed with Win32 error %lu.\n",
            (unsigned long)GetLastError()
        );
        destroy_inspect_context(&context);
        return EXIT_FAILURE;
    }

    context.pointer_size = logfile.LogfileHeader.PointerSize;
    context.trace_clock_domain = comtrace_etl_clock_domain(logfile.LogfileHeader.ReservedFlags);
    context.trace_frequency = strcmp(context.trace_clock_domain, "etw_qpc") == 0 &&
        logfile.LogfileHeader.PerfFreq.QuadPart > 0
            ? (ULONGLONG)logfile.LogfileHeader.PerfFreq.QuadPart
            : 0ULL;
    if (context.pointer_size != 4U && context.pointer_size != 8U) {
        fwprintf(stderr, L"Unsupported trace pointer size: %lu.\n", (unsigned long)context.pointer_size);
        CloseTrace(trace_handle);
        destroy_inspect_context(&context);
        return EXIT_FAILURE;
    }

    if (context.analysis_json) {
        context.analysis_status = comtrace_etl_set_source_details(&context, &logfile.LogfileHeader);
        if (context.analysis_status != COMTRACE_ANALYSIS_SUCCESS) {
            fwprintf(stderr, L"Could not preserve ETL trace header metadata (status=%u).\n",
                (unsigned int)context.analysis_status);
            CloseTrace(trace_handle);
            destroy_inspect_context(&context);
            return EXIT_FAILURE;
        }
    }

    if (!context.analysis_json) {
        wprintf(L"ComTrace 0.2.0\n");
        wprintf(L"%ls\n", context.has_filters ? L"ETL search" : L"ETL inspection");
        wprintf(L"Input: %ls\n", etl_path);
        wprintf(L"Sample limit: %lu\n\n", (unsigned long)context.sample_limit);
        wprintf(L"Trace clock: %ls (type %lu)\n",
            comtrace_etl_clock_display_name(logfile.LogfileHeader.ReservedFlags),
            (unsigned long)logfile.LogfileHeader.ReservedFlags);
        if (context.trace_frequency != 0ULL) {
            wprintf(L"Timestamp frequency: %llu Hz\n", (unsigned long long)context.trace_frequency);
        } else {
            wprintf(L"Timestamp frequency: unknown for this clock domain\n");
        }
        wprintf(L"Trace header: pointer_size=%lu processors=%lu buffer_size=%lu bytes buffers_written=%lu events_lost=%lu buffers_lost=%lu\n\n",
            (unsigned long)logfile.LogfileHeader.PointerSize,
            (unsigned long)logfile.LogfileHeader.NumberOfProcessors,
            (unsigned long)logfile.LogfileHeader.BufferSize,
            (unsigned long)logfile.LogfileHeader.BuffersWritten,
            (unsigned long)logfile.LogfileHeader.EventsLost,
            (unsigned long)logfile.LogfileHeader.BuffersLost);
        wprintf(L"Event samples:\n");
    }

    process_status = ProcessTrace(&trace_handle, 1U, NULL, NULL);
    close_status = CloseTrace(trace_handle);

    if (!context.has_filters) {
        if (comtrace_rpc_timeline_correlate_calls(&context.rpc_timeline) !=
            COMTRACE_RPC_TIMELINE_SUCCESS) {
            context.rpc_timeline_status = COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
        }
        comtrace_etl_link_rpc_records_to_endpoints(&context);
        if (comtrace_rpc_timeline_link_com_operations(
                &context.rpc_timeline,
                &context.timeline
            ) != COMTRACE_RPC_TIMELINE_SUCCESS) {
            context.rpc_timeline_status = COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
        }
        comtrace_etl_add_lifetime_records_to_graph(&context);
        if (comtrace_relationship_graph_link_ole_data_objects(
                &context.relationship_graph
            ) != COMTRACE_GRAPH_SUCCESS) {
            context.graph_status = COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
        if (comtrace_relationship_graph_link_rpc_com_calls(
                &context.relationship_graph
            ) != COMTRACE_GRAPH_SUCCESS) {
            context.graph_status = COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
        if (context.dde_timeline_status == COMTRACE_DDE_TIMELINE_SUCCESS) {
            context.dde_timeline_status =
                comtrace_dde_timeline_correlate(&context.dde_timeline);
        }
        if (comtrace_relationship_graph_add_ole_timeline(
                &context.relationship_graph,
                &context.ole_timeline,
                &context.process_lifecycle
            ) != COMTRACE_GRAPH_SUCCESS) {
            context.graph_status = COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
        if (comtrace_relationship_graph_add_rpc_timeline(
                &context.relationship_graph,
                &context.rpc_timeline,
                &context.process_lifecycle
            ) != COMTRACE_GRAPH_SUCCESS ||
            comtrace_relationship_graph_add_dde_timeline(
                &context.relationship_graph,
                &context.dde_timeline,
                &context.process_lifecycle
            ) != COMTRACE_GRAPH_SUCCESS) {
            context.graph_status = COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
        if (!context.analysis_json) {
            comtrace_etl_print_com_timeline_summary(&context);
            comtrace_etl_print_ole_timeline_summary(&context);
            comtrace_etl_print_rpc_timeline_summary(&context);
            comtrace_etl_print_rpc_endpoint_summary(&context);
            comtrace_etl_print_dde_timeline_summary(&context);
            comtrace_etl_print_lifetime_summary(&context);
            comtrace_etl_print_relationship_graph_summary(&context.relationship_graph);
            comtrace_etl_print_process_lifecycle_summary(
                &context.process_lifecycle,
                context.process_lifecycle_failures
            );
            comtrace_etl_print_image_lifecycle_summary(
                &context.image_lifecycle,
                context.image_lifecycle_failures
            );
        }
    }

    if (!context.analysis_json) {
    wprintf(L"\nEvent summary\n");
    wprintf(
        L"Events processed: %llu\n",
        (unsigned long long)context.total_events
    );
    wprintf(
        L"Events matching filters: %llu\n",
        (unsigned long long)context.matched_events
    );
    wprintf(
        L"Event samples printed: %lu\n",
        (unsigned long)context.sampled_events
    );
    kind_count = comtrace_event_catalog_count(&context.event_catalog);

    wprintf(
        L"Distinct event types: %llu\n",
        (unsigned long long)kind_count
    );
    wprintf(
        L"Event processing failures: %llu\n",
        (unsigned long long)context.processing_failures
    );

    wprintf(
        L"\nProvider GUID | Event ID | Version | Channel | Level | Opcode | Task | Keyword | Count\n"
    );

    for (index = 0U; index < kind_count; ++index) {
        const COMTRACE_EVENT_KIND *kind =
            comtrace_event_catalog_get(&context.event_catalog, index);

        if (kind == NULL) {
            continue;
        }

        comtrace_etl_print_guid(&kind->provider_id);

        wprintf(
            L" | %u | %u | %u | %u | %u | %u | 0x%016llX | %llu\n",
            (unsigned int)kind->descriptor.Id,
            (unsigned int)kind->descriptor.Version,
            (unsigned int)kind->descriptor.Channel,
            (unsigned int)kind->descriptor.Level,
            (unsigned int)kind->descriptor.Opcode,
            (unsigned int)kind->descriptor.Task,
            (unsigned long long)kind->descriptor.Keyword,
            (unsigned long long)kind->count
        );
    }
    }
    result = EXIT_SUCCESS;

    if (process_status != ERROR_SUCCESS) {
        fwprintf(
            stderr,
            L"ProcessTrace failed with status %lu.\n",
            (unsigned long)process_status
        );
        result = EXIT_FAILURE;
    }

    if (close_status != ERROR_SUCCESS) {
        fwprintf(
            stderr,
            L"CloseTrace failed with status %lu.\n",
            (unsigned long)close_status
        );
        result = EXIT_FAILURE;
    }

    if (context.record_status != COMTRACE_EVENT_RECORD_SUCCESS) {
        fwprintf(
            stderr,
            L"Event record copy failed with status %u.\n",
            (unsigned int)context.record_status
        );
        result = EXIT_FAILURE;
    }

    if (context.catalog_status != COMTRACE_EVENT_CATALOG_SUCCESS) {
        fwprintf(
            stderr,
            L"Event catalog update failed with status %u.\n",
            (unsigned int)context.catalog_status
        );
        result = EXIT_FAILURE;
    }

    if (context.processing_failures != 0ULL) {
        fwprintf(
            stderr,
            L"Event processing failures: %llu\n",
            (unsigned long long)context.processing_failures
        );
        result = EXIT_FAILURE;
    }

    if (context.timeline_status != COMTRACE_TIMELINE_SUCCESS) {
        fwprintf(stderr, L"COM timeline processing failed.\n");
        result = EXIT_FAILURE;
    }

    if (context.ole_timeline_status != COMTRACE_OLE_TIMELINE_SUCCESS) {
        fwprintf(stderr, L"OLE timeline processing failed.\n");
        result = EXIT_FAILURE;
    }

    if (context.dde_timeline_status != COMTRACE_DDE_TIMELINE_SUCCESS) {
        fwprintf(stderr, L"DDE timeline processing failed with status %u.\n", (unsigned int)context.dde_timeline_status);
        result = EXIT_FAILURE;
    }

    if (context.lifetime_status != COMTRACE_LIFETIME_SUCCESS) {
        fwprintf(stderr, L"COM lifetime analysis failed with status %u.\n",
            (unsigned int)context.lifetime_status);
        result = EXIT_FAILURE;
    }

    if (context.graph_status != COMTRACE_GRAPH_SUCCESS) {
        fwprintf(stderr, L"Relationship graph processing failed.\n");
        result = EXIT_FAILURE;
    }

    if (context.analysis_json) {
        if (context.rpc_timeline_status != COMTRACE_RPC_TIMELINE_SUCCESS) {
            fwprintf(stderr, L"RPC timeline processing failed with status %u.\\n",
                (unsigned int)context.rpc_timeline_status);
            result = EXIT_FAILURE;
        }
        if (context.rpc_endpoint_status != COMTRACE_RPC_ENDPOINT_SUCCESS) {
            fwprintf(stderr, L"RPC endpoint catalog processing failed with status %u.\\n",
                (unsigned int)context.rpc_endpoint_status);
            result = EXIT_FAILURE;
        }
        if (context.image_lifecycle_status != COMTRACE_IMAGE_LIFECYCLE_SUCCESS ||
            context.image_lifecycle_failures != 0ULL) {
            fwprintf(stderr, L"Image lifecycle decoding failed: status=%u failures=%llu\n",
                (unsigned int)context.image_lifecycle_status,
                (unsigned long long)context.image_lifecycle_failures);
            result = EXIT_FAILURE;
        }
        if (context.process_lifecycle_failures != 0ULL) {
            fwprintf(stderr, L"Process lifecycle decode failures: %llu\\n",
                (unsigned long long)context.process_lifecycle_failures);
            result = EXIT_FAILURE;
        }
        if (context.lifetime_decode_failures != 0ULL) {
            fwprintf(stderr, L"COM lifetime decode failures: %llu\\n",
                (unsigned long long)context.lifetime_decode_failures);
            result = EXIT_FAILURE;
        }
    }

    if (context.analysis_json && result == EXIT_SUCCESS) {
        result = comtrace_etl_write_analysis_json(
            &context, pe_image_path, process_id, process_generation);
    }

    destroy_inspect_context(&context);

    return result;
}

int comtrace_inspect_etl(
    const wchar_t *etl_path,
    const wchar_t *limit_text
)
{
    return inspect_etl_internal(etl_path, limit_text, NULL, FALSE, NULL, 0U, 0ULL);
}

int comtrace_search_etl(
    const wchar_t *etl_path,
    const COMTRACE_ETL_FILTERS *filters
)
{
    if (filters == NULL) {
        return EXIT_FAILURE;
    }

    return inspect_etl_internal(etl_path, NULL, filters, FALSE, NULL, 0U, 0ULL);
}

int comtrace_inspect_etl_analysis_json(const wchar_t *etl_path)
{
    return inspect_etl_internal(etl_path, L"100", NULL, TRUE, NULL, 0U, 0ULL);
}

int comtrace_inspect_etl_analysis_json_with_pe(
    const wchar_t *etl_path,
    const wchar_t *pe_image_path,
    DWORD process_id,
    ULONGLONG process_generation)
{
    if (pe_image_path == NULL || pe_image_path[0] == L'\0' ||
        process_id == 0U || process_generation == 0ULL) {
        return EXIT_FAILURE;
    }
    return inspect_etl_internal(
        etl_path, L"100", NULL, TRUE,
        pe_image_path, process_id, process_generation);
}
