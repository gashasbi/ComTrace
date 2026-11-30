#ifndef COMTRACE_RELATIONSHIP_GRAPH_INTERNAL_H
#define COMTRACE_RELATIONSHIP_GRAPH_INTERNAL_H

#include "relationship_graph.h"

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_reserve(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    size_t additional_nodes,
    size_t additional_edges,
    size_t additional_indexed_nodes
);

#ifdef COMTRACE_RELATIONSHIP_GRAPH_TESTING
void comtrace_relationship_graph_test_fail_next_reserve(void);
#endif

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_add_protocol_node(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_NODE_TYPE type,
    DWORD process_id,
    DWORD thread_id,
    const GUID *guid,
    ULONGLONG value,
    ULONGLONG process_generation,
    BOOL has_process_generation,
    size_t *index
);

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_add_protocol_edge(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_EDGE_TYPE type,
    size_t source_index,
    size_t target_index
);

#endif
