#ifndef COMTRACE_ANALYSIS_ADAPTERS_H
#define COMTRACE_ANALYSIS_ADAPTERS_H

#include "comtrace_analysis.h"
#include "process_lifecycle.h"
#include "image_lifecycle.h"
#include "relationship_graph.h"
#include "com_timeline.h"
#include "com_registry_catalog.h"
#include "pe_inspect.h"
#include "trace_compare.h"
#include "event_record.h"
#include "rpc_endpoint.h"

#ifdef __cplusplus
extern "C" {
#endif

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_raw_event_record(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const EVENT_RECORD *record,
    const char *source_id,
    unsigned long long record_index,
    unsigned long long timestamp_frequency,
    const char *timestamp_clock_domain
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_rpc_endpoint_catalog(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_RPC_ENDPOINT_CATALOG *catalog,
    const char *source_id,
    unsigned long long timestamp_frequency,
    const char *timestamp_clock_domain
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_process_lifecycle(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *catalog,
    const char *source_id
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_image_lifecycle(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_IMAGE_LIFECYCLE_CATALOG *catalog,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *process_catalog
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_lifetime_analysis(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_COM_LIFETIME_ANALYSIS *analysis,
    const char *source_id,
    const char *timestamp_clock_domain
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_registry_catalog(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_COM_REGISTRY_CATALOG *catalog,
    const char *source_id
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_trace_comparison(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_TRACE_COMPARISON *comparison,
    const char *left_source_id,
    const char *right_source_id
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_pe_image(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_PE_IMAGE *image,
    const char *module_name,
    const char *source_id
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_link_pe_imports_to_runtime_modules(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *pe_source_id,
    const char *runtime_source_id,
    DWORD process_id,
    ULONGLONG process_generation
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_relationship_graph(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_RELATIONSHIP_GRAPH *graph,
    const char *source_id
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_com_timeline(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_TIMELINE *timeline,
    const char *source_id,
    const char *timestamp_clock_domain
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_rpc_timeline(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_RPC_TIMELINE *timeline,
    const char *source_id,
    const char *timestamp_clock_domain
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_ole_timeline(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_OLE_TIMELINE *timeline,
    const char *source_id,
    const char *timestamp_clock_domain
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_dde_timeline(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_DDE_TIMELINE *timeline,
    const char *source_id,
    const char *timestamp_clock_domain
);

#ifdef __cplusplus
}
#endif

#endif
