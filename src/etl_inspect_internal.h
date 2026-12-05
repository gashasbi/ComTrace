#ifndef COMTRACE_ETL_INSPECT_INTERNAL_H
#define COMTRACE_ETL_INSPECT_INTERNAL_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <stddef.h>
#include <windows.h>
#include <evntrace.h>
#include <wchar.h>

#include "etl_inspect.h"
#include "event_catalog.h"
#include "event_record.h"
#include "com_timeline.h"
#include "ole_timeline.h"
#include "rpc_timeline.h"
#include "rpc_endpoint.h"
#include "dde_timeline.h"
#include "relationship_graph.h"
#include "process_lifecycle.h"
#include "image_lifecycle.h"
#include "com_lifetime_analysis.h"
#include "comtrace_analysis.h"

typedef struct {
    ULONGLONG total_events;
    ULONGLONG processing_failures;
    ULONG sample_limit;
    ULONG pointer_size;
    ULONG sampled_events;
    ULONGLONG matched_events;
    BOOL has_filters;
    COMTRACE_ETL_FILTERS filters;
    COMTRACE_EVENT_CATALOG event_catalog;
    COMTRACE_EVENT_RECORD_STATUS record_status;
    COMTRACE_EVENT_CATALOG_STATUS catalog_status;
    COMTRACE_TIMELINE timeline;
    COMTRACE_TIMELINE_STATUS timeline_status;
    COMTRACE_OLE_TIMELINE ole_timeline;
    COMTRACE_OLE_TIMELINE_STATUS ole_timeline_status;
    COMTRACE_RPC_TIMELINE rpc_timeline;
    COMTRACE_RPC_TIMELINE_STATUS rpc_timeline_status;
    COMTRACE_RPC_ENDPOINT_CATALOG rpc_endpoint_catalog;
    COMTRACE_RPC_ENDPOINT_STATUS rpc_endpoint_status;
    COMTRACE_DDE_TIMELINE dde_timeline;
    COMTRACE_DDE_TIMELINE_STATUS dde_timeline_status;
    COMTRACE_RELATIONSHIP_GRAPH relationship_graph;
    COMTRACE_GRAPH_STATUS graph_status;
    COMTRACE_PROCESS_LIFECYCLE_CATALOG process_lifecycle;
    ULONGLONG process_lifecycle_failures;
    COMTRACE_IMAGE_LIFECYCLE_CATALOG image_lifecycle;
    ULONGLONG image_lifecycle_failures;
    COMTRACE_IMAGE_LIFECYCLE_STATUS image_lifecycle_status;
    COMTRACE_COM_LIFETIME_ANALYSIS lifetime_analysis;
    COMTRACE_LIFETIME_STATUS lifetime_status;
    ULONGLONG lifetime_decode_failures;
    ULONGLONG trace_frequency;
    const char *trace_clock_domain;
    BOOL analysis_json;
    BOOL analysis_document_initialized;
    COMTRACE_ANALYSIS_DOCUMENT analysis_document;
    COMTRACE_ANALYSIS_STATUS analysis_status;
    char *analysis_source_path;
} ETL_INSPECT_CONTEXT;

void comtrace_etl_print_guid(const GUID *guid);

BOOL comtrace_etl_get_tracelogging_event_name(
    const EVENT_RECORD *event_record,
    wchar_t *event_name,
    size_t event_name_capacity
);

void comtrace_etl_print_com_lifetime_event_classification(
    const EVENT_RECORD *event_record
);

BOOL comtrace_etl_is_com_lifetime_event_record(
    const EVENT_RECORD *event_record
);

void comtrace_etl_print_ole_event_classification(const EVENT_RECORD *event_record);
void comtrace_etl_print_com_event_classification(const EVENT_RECORD *event_record);
void comtrace_etl_print_com_rundown_event_classification(
    const EVENT_RECORD *event_record
);
void comtrace_etl_print_com_runtime_event_classification(
    const EVENT_RECORD *event_record
);
void comtrace_etl_print_rpc_event_classification(const EVENT_RECORD *event_record);
void comtrace_etl_print_rpcss_event_classification(const EVENT_RECORD *event_record);

void comtrace_etl_add_lifetime_analysis_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
);
void comtrace_etl_add_lifetime_records_to_graph(ETL_INSPECT_CONTEXT *context);
void comtrace_etl_print_lifetime_summary(const ETL_INSPECT_CONTEXT *context);

char *comtrace_etl_path_to_utf8(const wchar_t *path);
COMTRACE_ANALYSIS_STATUS comtrace_etl_set_source_details(
    ETL_INSPECT_CONTEXT *context,
    const TRACE_LOGFILE_HEADER *header
);
int comtrace_etl_write_analysis_json(
    ETL_INSPECT_CONTEXT *context,
    const wchar_t *pe_image_path,
    DWORD process_id,
    ULONGLONG process_generation
);

void comtrace_etl_add_com_timeline_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
);

void comtrace_etl_add_rpcss_endpoint_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
);

void comtrace_etl_print_rpc_endpoint_summary(
    const ETL_INSPECT_CONTEXT *context
);

void comtrace_etl_add_rpc_timeline_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
);

void comtrace_etl_link_rpc_records_to_endpoints(
    ETL_INSPECT_CONTEXT *context
);

void comtrace_etl_print_rpc_timeline_summary(
    const ETL_INSPECT_CONTEXT *context
);

void comtrace_etl_print_com_timeline_summary(
    const ETL_INSPECT_CONTEXT *context
);

void comtrace_etl_add_ole_timeline_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
);

void comtrace_etl_add_dde_timeline_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
);

void comtrace_etl_print_ole_timeline_summary(
    const ETL_INSPECT_CONTEXT *context
);

void comtrace_etl_print_dde_timeline_summary(
    const ETL_INSPECT_CONTEXT *context
);

void comtrace_etl_add_process_lifecycle_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
);

void comtrace_etl_add_image_lifecycle_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
);

void comtrace_etl_add_relationship_graph_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
);

#endif
