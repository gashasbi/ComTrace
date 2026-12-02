#ifndef COMTRACE_ANALYSIS_ADAPTERS_H
#define COMTRACE_ANALYSIS_ADAPTERS_H

#include "comtrace_analysis.h"
#include "process_lifecycle.h"
#include "relationship_graph.h"

#ifdef __cplusplus
extern "C" {
#endif

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_process_lifecycle(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *catalog,
    const char *source_id
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_add_relationship_graph(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_RELATIONSHIP_GRAPH *graph,
    const char *source_id
);

#ifdef __cplusplus
}
#endif

#endif
