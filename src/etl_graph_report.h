#ifndef COMTRACE_ETL_GRAPH_REPORT_H
#define COMTRACE_ETL_GRAPH_REPORT_H

#include <windows.h>
#include "relationship_graph.h"
#include "process_lifecycle.h"
#include "image_lifecycle.h"

void comtrace_etl_print_relationship_graph_summary(
    const COMTRACE_RELATIONSHIP_GRAPH *graph
);

void comtrace_etl_print_process_lifecycle_summary(
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *catalog,
    ULONGLONG decode_failures
);

void comtrace_etl_print_image_lifecycle_summary(
    const COMTRACE_IMAGE_LIFECYCLE_CATALOG *catalog,
    ULONGLONG decode_failures
);

#endif
