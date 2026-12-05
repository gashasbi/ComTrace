#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include "relationship_graph.h"
#include "process_lifecycle.h"
#include "image_lifecycle.h"
#include "etl_graph_report.h"

static void print_guid(const GUID *guid)
{
    wprintf(
        L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        (unsigned long)guid->Data1,
        (unsigned int)guid->Data2,
        (unsigned int)guid->Data3,
        (unsigned int)guid->Data4[0],
        (unsigned int)guid->Data4[1],
        (unsigned int)guid->Data4[2],
        (unsigned int)guid->Data4[3],
        (unsigned int)guid->Data4[4],
        (unsigned int)guid->Data4[5],
        (unsigned int)guid->Data4[6],
        (unsigned int)guid->Data4[7]
    );
}

static const wchar_t *relationship_edge_name(COMTRACE_GRAPH_EDGE_TYPE type)
{
    switch (type) {
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD:
        return L"process_owns_thread";
    case COMTRACE_GRAPH_EDGE_PROCESS_CALLS_PROCESS:
        return L"process_calls_process";
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_CALL:
        return L"thread_initiates_call";
    case COMTRACE_GRAPH_EDGE_CALL_TARGETS_THREAD:
        return L"call_targets_thread";
    case COMTRACE_GRAPH_EDGE_THREAD_HAS_ACTIVITY:
        return L"thread_has_activity";
    case COMTRACE_GRAPH_EDGE_ACTIVITY_RELATED_TO:
        return L"activity_related_to";
    case COMTRACE_GRAPH_EDGE_CALL_HAS_ACTIVITY:
        return L"call_has_activity";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_OBJECT:
        return L"process_owns_object";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_LIFETIME_OBJECT:
        return L"process_owns_lifetime_object";
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_HAS_CLSID:
        return L"lifetime_object_has_clsid";
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_EXPOSES_IID:
        return L"lifetime_object_exposes_iid";
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_HAS_ACTIVITY:
        return L"lifetime_object_has_activity";
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_MAPS_TO_NATIVE_OBJECT:
        return L"lifetime_object_maps_to_native_object";
    case COMTRACE_GRAPH_EDGE_CALL_USES_OBJECT:
        return L"call_uses_object";
    case COMTRACE_GRAPH_EDGE_OBJECT_HAS_CLSID:
        return L"object_has_clsid";
    case COMTRACE_GRAPH_EDGE_OBJECT_HAS_IPID:
        return L"object_has_ipid";
    case COMTRACE_GRAPH_EDGE_IPID_SUPPORTS_IID:
        return L"ipid_supports_iid";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_RPC_CALL:
        return L"process_owns_rpc_call";
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_RPC_CALL:
        return L"thread_initiates_rpc_call";
    case COMTRACE_GRAPH_EDGE_RPC_CALL_HAS_ACTIVITY:
        return L"rpc_call_has_activity";
    case COMTRACE_GRAPH_EDGE_RPC_CALL_USES_INTERFACE:
        return L"rpc_call_uses_interface";
    case COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_RPC_CALL:
        return L"rpc_call_correlates_with_rpc_call";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_CONVERSATION:
        return L"process_owns_dde_conversation";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_TRANSACTION:
        return L"process_owns_dde_transaction";
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_DDE_TRANSACTION:
        return L"thread_initiates_dde_transaction";
    case COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_IN_CONVERSATION:
        return L"dde_transaction_in_conversation";
    case COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_HAS_CORRELATION:
        return L"dde_transaction_has_correlation";
    case COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_EXCHANGES_WITH:
        return L"dde_transaction_exchanges_with";
    case COMTRACE_GRAPH_EDGE_DDE_CONVERSATION_CORRELATES_WITH:
        return L"dde_conversation_correlates_with";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_OLE_OPERATION:
        return L"process_owns_ole_operation";
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_OLE_OPERATION:
        return L"thread_initiates_ole_operation";
    case COMTRACE_GRAPH_EDGE_OLE_OPERATION_HAS_ACTIVITY:
        return L"ole_operation_has_activity";
    case COMTRACE_GRAPH_EDGE_OBJECT_EXPOSES_IID:
        return L"object_exposes_iid";
    case COMTRACE_GRAPH_EDGE_OLE_OPERATION_USES_DATA_OBJECT:
        return L"ole_operation_uses_data_object";
    case COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_COM_CALL:
        return L"rpc_call_correlates_with_com_call";
    case COMTRACE_GRAPH_EDGE_PROCESS_COMPLETES_RPC_CALL:
        return L"process_completes_rpc_call";
    case COMTRACE_GRAPH_EDGE_THREAD_COMPLETES_RPC_CALL:
        return L"thread_completes_rpc_call";
    case COMTRACE_GRAPH_EDGE_PROCESS_OBSERVES_OLE_OPERATION:
        return L"process_observes_ole_operation";
    case COMTRACE_GRAPH_EDGE_THREAD_COMPLETES_OLE_OPERATION:
        return L"thread_completes_ole_operation";
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_CALLBACK:
        return L"process_owns_dde_callback";
    case COMTRACE_GRAPH_EDGE_THREAD_RECEIVES_DDE_CALLBACK:
        return L"thread_receives_dde_callback";
    case COMTRACE_GRAPH_EDGE_DDE_CALLBACK_HAS_CORRELATION:
        return L"dde_callback_has_correlation";
    default:
        return L"unknown";
    }
}

static void print_relationship_graph_node(
    const COMTRACE_GRAPH_NODE *node
)
{
    if (node == NULL) {
        wprintf(L"unknown");
        return;
    }

    switch (node->type) {
    case COMTRACE_GRAPH_NODE_PROCESS:
        wprintf(L"process:%lu", (unsigned long)node->process_id);
        if (node->has_process_generation) {
            wprintf(
                L" generation=%llu",
                (unsigned long long)node->process_generation
            );
        } else {
            wprintf(L" generation=unknown");
        }
        break;
    case COMTRACE_GRAPH_NODE_THREAD:
        wprintf(
            L"thread:%lu/%lu",
            (unsigned long)node->process_id,
            (unsigned long)node->thread_id
        );
        if (node->has_process_generation) {
            wprintf(
                L" generation=%llu",
                (unsigned long long)node->process_generation
            );
        } else {
            wprintf(L" generation=unknown");
        }
        break;
    case COMTRACE_GRAPH_NODE_ACTIVITY:
        wprintf(L"activity:");
        print_guid(&node->guid);
        break;
    case COMTRACE_GRAPH_NODE_CALL:
        wprintf(L"call:0x%llx", (unsigned long long)node->value);
        break;
    case COMTRACE_GRAPH_NODE_COM_OBJECT:
        wprintf(
            L"com-object:%lu/0x%llx observations=%llu",
            (unsigned long)node->process_id,
            (unsigned long long)node->value,
            (unsigned long long)node->observation_count
        );
        if (node->has_process_generation) {
            wprintf(
                L" generation=%llu",
                (unsigned long long)node->process_generation
            );
        } else {
            wprintf(L" generation=unknown");
        }
        if (node->has_observed_timestamp) {
            wprintf(
                L" observed_ticks=%lld..%lld",
                (long long)node->first_seen_timestamp,
                (long long)node->last_seen_timestamp
            );
        }
        break;
    case COMTRACE_GRAPH_NODE_COM_LIFETIME_OBJECT:
        wprintf(
            L"com-lifetime-object:%lu/0x%llx observations=%llu",
            (unsigned long)node->process_id,
            (unsigned long long)node->value,
            (unsigned long long)node->observation_count
        );
        if (node->has_process_generation) {
            wprintf(L" generation=%llu",
                (unsigned long long)node->process_generation);
        } else {
            wprintf(L" generation=unknown");
        }
        if (node->has_observed_timestamp) {
            wprintf(L" observed_ticks=%lld..%lld",
                (long long)node->first_seen_timestamp,
                (long long)node->last_seen_timestamp);
        }
        break;
    case COMTRACE_GRAPH_NODE_CLSID:
        wprintf(L"clsid:");
        print_guid(&node->guid);
        break;
    case COMTRACE_GRAPH_NODE_IID:
        wprintf(L"iid:");
        print_guid(&node->guid);
        break;
    case COMTRACE_GRAPH_NODE_IPID:
        wprintf(L"ipid:");
        print_guid(&node->guid);
        wprintf(L" observations=%llu", (unsigned long long)node->observation_count);
        if (node->has_observed_timestamp) {
            wprintf(
                L" observed_ticks=%lld..%lld",
                (long long)node->first_seen_timestamp,
                (long long)node->last_seen_timestamp
            );
        }
        break;
    case COMTRACE_GRAPH_NODE_RPC_CALL:
        wprintf(L"rpc-call:%lu/%llu", (unsigned long)node->process_id, (unsigned long long)node->value);
        break;
    case COMTRACE_GRAPH_NODE_RPC_INTERFACE:
        wprintf(L"rpc-interface:");
        print_guid(&node->guid);
        break;
    case COMTRACE_GRAPH_NODE_DDE_CONVERSATION:
        wprintf(L"dde-conversation:%lu/%llu", (unsigned long)node->process_id, (unsigned long long)node->value);
        break;
    case COMTRACE_GRAPH_NODE_DDE_TRANSACTION:
        wprintf(L"dde-transaction:%lu/%llu", (unsigned long)node->process_id, (unsigned long long)node->value);
        break;
    case COMTRACE_GRAPH_NODE_DDE_CONVERSATION_CORRELATION:
        wprintf(L"dde-conversation-correlation:%llu", (unsigned long long)node->value);
        break;
    case COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION:
        wprintf(L"dde-transaction-correlation:%llu", (unsigned long long)node->value);
        break;
    case COMTRACE_GRAPH_NODE_DDE_CALLBACK:
        wprintf(L"dde-callback:%lu/%llu",
            (unsigned long)node->process_id,
            (unsigned long long)node->value);
        break;
    case COMTRACE_GRAPH_NODE_OLE_OPERATION:
        wprintf(L"ole-operation:%lu/%llu", (unsigned long)node->process_id, (unsigned long long)node->value);
        if (node->label[0] != L'\0') {
            wprintf(L" name=%ls", node->label);
        }
        break;
    default:
        wprintf(L"unknown");
        break;
    }
}

void comtrace_etl_print_relationship_graph_summary(
    const COMTRACE_RELATIONSHIP_GRAPH *graph
)
{
    size_t index;
    size_t displayed;
    size_t known_process_generations = 0U;
    size_t unknown_process_generations = 0U;

    if (graph == NULL) {
        return;
    }

    wprintf(L"\nRelationship graph summary\n");
    wprintf(
        L"OLE operation nodes: %llu\n",
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_OLE_OPERATION)
    );
    wprintf(
        L"Protocol nodes: rpc_calls=%llu rpc_interfaces=%llu dde_conversations=%llu dde_transactions=%llu dde_callbacks=%llu\n",
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_RPC_CALL),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_RPC_INTERFACE),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_DDE_TRANSACTION),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_DDE_CALLBACK)
    );
    wprintf(
        L"Protocol edges: rpc_pairs=%llu dde_exchanges=%llu dde_conversation_links=%llu dde_callback_links=%llu\n",
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_RPC_CALL),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_EXCHANGES_WITH),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_DDE_CONVERSATION_CORRELATES_WITH),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_DDE_CALLBACK_HAS_CORRELATION)
    );
    wprintf(
        L"Cross-layer links: rpc_com_calls=%llu ole_data_objects=%llu\n",
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_COM_CALL),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_OLE_OPERATION_USES_DATA_OBJECT)
    );
    wprintf(
        L"Nodes: processes=%llu threads=%llu activities=%llu calls=%llu objects=%llu instrumented_objects=%llu clsids=%llu iids=%llu ipids=%llu\n",
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_PROCESS),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_THREAD),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_ACTIVITY),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_CALL),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_COM_OBJECT),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_COM_LIFETIME_OBJECT),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_CLSID),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_IID),
        (unsigned long long)comtrace_relationship_graph_node_count(graph, COMTRACE_GRAPH_NODE_IPID)
    );
    wprintf(
        L"Edges: process_calls_process=%llu thread_initiates_call=%llu call_targets_thread=%llu call_uses_object=%llu related_activity=%llu object_ipid=%llu ipid_iid=%llu lifetime_objects_owned=%llu lifetime_object_activity=%llu\n",
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_PROCESS_CALLS_PROCESS),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_THREAD_INITIATES_CALL),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_CALL_TARGETS_THREAD),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_CALL_USES_OBJECT),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_ACTIVITY_RELATED_TO),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_OBJECT_HAS_IPID),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_IPID_SUPPORTS_IID),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_LIFETIME_OBJECT),
        (unsigned long long)comtrace_relationship_graph_edge_count(graph, COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_HAS_ACTIVITY)
    );

    for (index = 0U; index < graph->node_count; ++index) {
        const COMTRACE_GRAPH_NODE *node = &graph->nodes[index];

        if (node->type != COMTRACE_GRAPH_NODE_PROCESS) {
            continue;
        }

        if (node->has_process_generation) {
            ++known_process_generations;
        } else {
            ++unknown_process_generations;
        }
    }

    wprintf(
        L"Process node generations: known=%llu unknown=%llu\n",
        (unsigned long long)known_process_generations,
        (unsigned long long)unknown_process_generations
    );

    displayed = graph->edge_count > 100U ? 100U : graph->edge_count;
    for (index = 0U; index < displayed; ++index) {
        const COMTRACE_GRAPH_EDGE *edge =
            comtrace_relationship_graph_get_edge(graph, index);

        if (edge == NULL) {
            continue;
        }

        wprintf(L"  edge=%ls source=", relationship_edge_name(edge->type));
        print_relationship_graph_node(
            comtrace_relationship_graph_get_node(graph, edge->source_index)
        );
        wprintf(L" target=");
        print_relationship_graph_node(
            comtrace_relationship_graph_get_node(graph, edge->target_index)
        );
        wprintf(L"\n");
    }

    if (graph->edge_count > displayed) {
        wprintf(
            L"  graph_display_limit=100 remaining=%llu\n",
            (unsigned long long)(graph->edge_count - displayed)
        );
    }
}

void comtrace_etl_print_process_lifecycle_summary(
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *catalog,
    ULONGLONG decode_failures
)
{
    size_t index;
    size_t displayed;

    if (catalog == NULL) {
        return;
    }

    wprintf(L"\nProcess lifecycle summary\n");
    wprintf(
        L"Process lifecycle events: start=%llu end=%llu dc_start=%llu dc_end=%llu defunct=%llu decode_failures=%llu\n",
        (unsigned long long)catalog->start_events,
        (unsigned long long)catalog->end_events,
        (unsigned long long)catalog->dc_start_events,
        (unsigned long long)catalog->dc_end_events,
        (unsigned long long)catalog->defunct_events,
        (unsigned long long)decode_failures
    );
    wprintf(
        L"Observed process generations: %llu\n",
        (unsigned long long)catalog->count
    );

    displayed = catalog->count > 50U ? 50U : catalog->count;
    for (index = 0U; index < displayed; ++index) {
        const COMTRACE_PROCESS_LIFETIME *lifetime =
            &catalog->items[index];

        wprintf(
            L"  process=%lu generation=%llu",
            (unsigned long)lifetime->process_id,
            (unsigned long long)lifetime->generation
        );

        if (lifetime->has_parent_process_id) {
            wprintf(L" parent=%lu", (unsigned long)lifetime->parent_process_id);
        }

        if (lifetime->started_during_trace) {
            wprintf(L" start_ticks=%lld", (long long)lifetime->first_seen_timestamp);
        } else if (lifetime->has_first_seen_timestamp) {
            wprintf(L" start_kind=rundown first_seen_ticks=%lld", (long long)lifetime->first_seen_timestamp);
        } else {
            wprintf(L" start_kind=unknown");
        }

        if (lifetime->has_end_timestamp) {
            wprintf(L" end_ticks=%lld", (long long)lifetime->end_timestamp);
        } else {
            wprintf(L" end_ticks=unknown");
        }

        if (lifetime->has_trace_end_timestamp) {
            wprintf(
                L" running_at_trace_end=true trace_end_ticks=%lld",
                (long long)lifetime->trace_end_timestamp
            );
        }

        wprintf(L"\n");
    }

    if (catalog->count > displayed) {
        wprintf(
            L"  process_generation_display_limit=50 remaining=%llu\n",
            (unsigned long long)(catalog->count - displayed)
        );
    }
}

void comtrace_etl_print_image_lifecycle_summary(
    const COMTRACE_IMAGE_LIFECYCLE_CATALOG *catalog,
    ULONGLONG decode_failures)
{
    size_t index;
    size_t displayed;

    if (catalog == NULL) return;
    wprintf(L"\nImage lifecycle summary\n");
    wprintf(L"Image events: load=%llu unload=%llu dc_start=%llu dc_end=%llu decode_failures=%llu\n",
        (unsigned long long)catalog->load_events,
        (unsigned long long)catalog->unload_events,
        (unsigned long long)catalog->dc_start_events,
        (unsigned long long)catalog->dc_end_events,
        (unsigned long long)decode_failures);
    wprintf(L"Observed image events: %llu\n", (unsigned long long)catalog->count);
    displayed = catalog->count > 50U ? 50U : catalog->count;
    for (index = 0U; index < displayed; ++index) {
        const COMTRACE_IMAGE_EVENT *event = &catalog->items[index];
        wprintf(L"  image_event=%ls process=%lu base=0x%llX size=0x%llX path=%ls\n",
            comtrace_image_lifecycle_event_name(event->type),
            (unsigned long)event->process_id,
            (unsigned long long)event->image_base,
            (unsigned long long)event->image_size,
            event->image_path);
    }
    if (catalog->count > displayed) {
        wprintf(L"  image_event_display_limit=50 remaining=%llu\n",
            (unsigned long long)(catalog->count - displayed));
    }
}

