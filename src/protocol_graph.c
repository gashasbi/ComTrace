#include "relationship_graph_internal.h"

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int add_capacity_count(size_t *count, size_t amount)
{
    if (amount > (size_t)-1 - *count) {
        return 0;
    }
    *count += amount;
    return 1;
}

static int is_usable_rpc_record(const COMTRACE_RPC_TIMELINE_RECORD *record)
{
    return record->process_id != 0U && (record->has_start || record->has_stop);
}

static COMTRACE_GRAPH_STATUS reserve_rpc_timeline_capacity(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_RPC_TIMELINE *timeline
)
{
    size_t additional_nodes = 0U;
    size_t additional_edges = 0U;
    size_t additional_indexed_nodes = 0U;
    size_t index;

    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record = &timeline->records[index];
        size_t has_stop_process = record->has_stop && record->stop_process_id != 0U;
        size_t has_stop_thread = has_stop_process && record->stop_thread_id != 0U;
        size_t has_thread = record->thread_id != 0U;

        if (!is_usable_rpc_record(record)) {
            continue;
        }
        if (!add_capacity_count(&additional_nodes,
                2U + has_thread + has_stop_process + has_stop_thread +
                (size_t)record->has_interface_uuid + (size_t)record->has_activity_id) ||
            !add_capacity_count(&additional_edges,
                1U + 2U * has_thread + has_stop_process + 2U * has_stop_thread +
                (size_t)record->has_interface_uuid + (size_t)record->has_activity_id)) {
            return COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
        if (!add_capacity_count(&additional_indexed_nodes,
                1U + has_thread + has_stop_process + has_stop_thread +
                (size_t)record->has_activity_id)) {
            return COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
    }

    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record = &timeline->records[index];
        size_t target = record->correlated_record_index;
        if (record->has_correlated_record && target < timeline->record_count &&
            index < target && is_usable_rpc_record(record) &&
            is_usable_rpc_record(&timeline->records[target]) &&
            !add_capacity_count(&additional_edges, 1U)) {
            return COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
    }
    return comtrace_relationship_graph_reserve(
        graph, additional_nodes, additional_edges, additional_indexed_nodes);
}

static COMTRACE_GRAPH_STATUS reserve_dde_timeline_capacity(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_DDE_TIMELINE *timeline
)
{
    size_t additional_nodes = 0U;
    size_t additional_edges = 0U;
    size_t additional_indexed_nodes = 0U;
    size_t index;

    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_DDE_TIMELINE_RECORD *record = &timeline->records[index];
        size_t has_transaction = record->transaction_instance_id != 0ULL;
        size_t has_callback = record->has_callback && !has_transaction;
        size_t has_thread = record->thread_id != 0U;
        size_t has_conversation = record->conversation_id != 0ULL;
        size_t has_conversation_correlation =
            has_conversation && record->conversation_correlation_id != 0ULL;
        size_t has_transaction_correlation =
            has_transaction && record->transaction_correlation_id != 0ULL;
        size_t has_callback_correlation =
            has_callback && record->transaction_correlation_id != 0ULL;

        if (record->process_id == 0U) {
            continue;
        }
        if (!add_capacity_count(&additional_nodes,
                1U + has_thread + has_conversation + has_conversation_correlation +
                has_transaction + has_transaction_correlation +
                has_callback + has_callback_correlation) ||
            !add_capacity_count(&additional_edges,
                has_thread + has_conversation + has_conversation_correlation +
                has_transaction + (has_transaction && has_conversation) +
                (has_transaction && has_thread) + has_transaction_correlation +
                has_callback + has_callback_correlation + (has_callback && has_thread))) {
            return COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
        if (!add_capacity_count(&additional_indexed_nodes, 1U + has_thread)) {
            return COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
    }

    for (index = 0U; index < timeline->exchange_count; ++index) {
        const COMTRACE_DDE_EXCHANGE *exchange = &timeline->exchanges[index];
        if (exchange->client_record_index >= timeline->record_count ||
            exchange->server_record_index >= timeline->record_count) {
            continue;
        }
        {
            const COMTRACE_DDE_TIMELINE_RECORD *client =
                &timeline->records[exchange->client_record_index];
            const COMTRACE_DDE_TIMELINE_RECORD *server =
                &timeline->records[exchange->server_record_index];
            int client_has_node = client->process_id != 0U &&
                (client->transaction_instance_id != 0ULL || client->has_callback);
            int server_has_node = server->process_id != 0U &&
                (server->transaction_instance_id != 0ULL || server->has_callback);
            if (client_has_node && server_has_node &&
                !add_capacity_count(&additional_edges, 1U)) {
                return COMTRACE_GRAPH_ALLOCATION_FAILED;
            }
        }
    }
    return comtrace_relationship_graph_reserve(
        graph, additional_nodes, additional_edges, additional_indexed_nodes);
}

static COMTRACE_GRAPH_STATUS reserve_ole_timeline_capacity(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_OLE_TIMELINE *timeline
)
{
    size_t additional_nodes = 0U;
    size_t additional_edges = 0U;
    size_t additional_indexed_nodes = 0U;
    size_t index;

    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_OLE_TIMELINE_RECORD *record = &timeline->records[index];
        size_t has_stop_process = record->has_stop && record->stop_process_id != 0U;
        size_t has_stop_thread = has_stop_process && record->stop_thread_id != 0U;
        size_t has_thread = record->thread_id != 0U;
        size_t has_related_edge = record->has_related_activity_id &&
            record->has_activity_id &&
            memcmp(&record->activity_id, &record->related_activity_id, sizeof(GUID)) != 0;

        if (record->process_id == 0U || (!record->has_start && !record->has_stop)) {
            continue;
        }
        if (!add_capacity_count(&additional_nodes,
                2U + has_thread + has_stop_process + has_stop_thread +
                (size_t)record->has_activity_id + (size_t)record->has_related_activity_id) ||
            !add_capacity_count(&additional_edges,
                1U + 2U * has_thread + has_stop_process + 2U * has_stop_thread +
                (size_t)record->has_activity_id + has_related_edge)) {
            return COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
        if (!add_capacity_count(&additional_indexed_nodes,
                1U + has_thread + has_stop_process + has_stop_thread +
                (size_t)record->has_activity_id + (size_t)record->has_related_activity_id)) {
            return COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
    }
    return comtrace_relationship_graph_reserve(
        graph, additional_nodes, additional_edges, additional_indexed_nodes);
}

static COMTRACE_GRAPH_STATUS add_protocol_node(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_NODE_TYPE type,
    DWORD process_id,
    DWORD thread_id,
    const GUID *guid,
    ULONGLONG value,
    size_t *node_index
)
{
    return comtrace_relationship_graph_add_protocol_node(
        graph,
        type,
        process_id,
        thread_id,
        guid,
        value,
        0ULL,
        FALSE,
        node_index
    );
}

static COMTRACE_GRAPH_STATUS add_scoped_node(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_NODE_TYPE type,
    DWORD process_id,
    DWORD thread_id,
    const GUID *guid,
    ULONGLONG value,
    ULONGLONG process_generation,
    BOOL has_process_generation,
    size_t *node_index
)
{
    return comtrace_relationship_graph_add_protocol_node(
        graph,
        type,
        process_id,
        thread_id,
        guid,
        value,
        process_generation,
        has_process_generation,
        node_index
    );
}

static void record_protocol_observation(
    COMTRACE_GRAPH_NODE *node,
    LONGLONG timestamp
)
{
    if (node == NULL) {
        return;
    }

    if (!node->has_observed_timestamp) {
        node->first_seen_timestamp = timestamp;
        node->last_seen_timestamp = timestamp;
        node->has_observed_timestamp = TRUE;
        return;
    }

    if (timestamp < node->first_seen_timestamp) {
        node->first_seen_timestamp = timestamp;
    }
    if (timestamp > node->last_seen_timestamp) {
        node->last_seen_timestamp = timestamp;
    }
}

static COMTRACE_GRAPH_STATUS add_protocol_edge(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_EDGE_TYPE type,
    size_t source,
    size_t target
)
{
    return comtrace_relationship_graph_add_protocol_edge(
        graph,
        type,
        source,
        target
    );
}

static COMTRACE_GRAPH_STATUS add_rpc_record(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_RPC_TIMELINE_RECORD *record,
    size_t record_index,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *process_lifecycle,
    size_t *rpc_node_index
)
{
    size_t process_index;
    size_t thread_index;
    size_t interface_index;
    size_t activity_index;
    ULONGLONG generation = 0ULL;
    BOOL has_generation = FALSE;
    COMTRACE_GRAPH_STATUS status;

    if (record->process_id == 0U || (!record->has_start && !record->has_stop)) {
        return COMTRACE_GRAPH_SUCCESS;
    }
    if (process_lifecycle != NULL) {
        LONGLONG timestamp = (LONGLONG)(record->has_start
            ? record->start_timestamp
            : record->stop_timestamp);
        has_generation = comtrace_process_lifecycle_resolve_generation(
            process_lifecycle, record->process_id, timestamp, &generation);
    }
    status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_RPC_CALL,
        record->process_id, 0U,
        record->has_activity_id ? &record->activity_id : NULL,
        (ULONGLONG)record_index + 1ULL,
        generation, has_generation, rpc_node_index);
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }
    status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_PROCESS,
        record->process_id, 0U, NULL, 0ULL,
        generation, has_generation, &process_index);
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }
    status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_RPC_CALL,
        process_index, *rpc_node_index);
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }

    if (record->thread_id != 0U) {
        status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_THREAD,
            record->process_id, record->thread_id, NULL, 0ULL,
            generation, has_generation, &thread_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
        status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD,
            process_index, thread_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
        status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_THREAD_INITIATES_RPC_CALL,
            thread_index, *rpc_node_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    if (record->has_stop && record->stop_process_id != 0U) {
        size_t stop_process_index;
        ULONGLONG stop_generation = 0ULL;
        BOOL has_stop_generation = FALSE;
        if (process_lifecycle != NULL) {
            has_stop_generation = comtrace_process_lifecycle_resolve_generation(
                process_lifecycle, record->stop_process_id,
                (LONGLONG)record->stop_timestamp, &stop_generation);
        }
        status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_PROCESS,
            record->stop_process_id, 0U, NULL, 0ULL,
            stop_generation, has_stop_generation, &stop_process_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
        status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_COMPLETES_RPC_CALL,
            stop_process_index, *rpc_node_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
        if (record->stop_thread_id != 0U) {
            size_t stop_thread_index;
            status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_THREAD,
                record->stop_process_id, record->stop_thread_id, NULL, 0ULL,
                stop_generation, has_stop_generation, &stop_thread_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
            status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD,
                stop_process_index, stop_thread_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
            status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_THREAD_COMPLETES_RPC_CALL,
                stop_thread_index, *rpc_node_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
    }

    if (record->has_interface_uuid) {
        graph->nodes[*rpc_node_index].related_guid = record->interface_uuid;
        graph->nodes[*rpc_node_index].has_related_guid = TRUE;
        status = add_protocol_node(graph, COMTRACE_GRAPH_NODE_RPC_INTERFACE,
            0U, 0U, &record->interface_uuid, 0ULL, &interface_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
        status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_RPC_CALL_USES_INTERFACE,
            *rpc_node_index, interface_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    if (record->has_activity_id) {
        status = add_protocol_node(graph, COMTRACE_GRAPH_NODE_ACTIVITY,
            0U, 0U, &record->activity_id, 0ULL, &activity_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
        status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_RPC_CALL_HAS_ACTIVITY,
            *rpc_node_index, activity_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }
    return COMTRACE_GRAPH_SUCCESS;
}

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_add_rpc_timeline(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_RPC_TIMELINE *timeline,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *process_lifecycle
)
{
    size_t index;
    size_t *node_indices;

    if (graph == NULL || timeline == NULL) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }
    if (timeline->record_count != 0U && timeline->records == NULL) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }
    if (timeline->record_count == 0U) {
        return COMTRACE_GRAPH_SUCCESS;
    }
    if (timeline->record_count > (size_t)-1 / sizeof(*node_indices)) {
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }
    node_indices = (size_t *)malloc(timeline->record_count * sizeof(*node_indices));
    if (node_indices == NULL) {
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }
    {
        COMTRACE_GRAPH_STATUS status = reserve_rpc_timeline_capacity(graph, timeline);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            free(node_indices);
            return status;
        }
    }
    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record = &timeline->records[index];
        COMTRACE_GRAPH_STATUS status;
        node_indices[index] = (size_t)-1;
        if (!record->has_start && !record->has_stop) {
            continue;
        }
        status = add_rpc_record(graph, record, index, process_lifecycle,
            &node_indices[index]);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            free(node_indices);
            return status;
        }
    }
    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record = &timeline->records[index];
        if (!record->has_correlated_record ||
            record->correlated_record_index >= timeline->record_count ||
            node_indices[index] == (size_t)-1 ||
            node_indices[record->correlated_record_index] == (size_t)-1 ||
            index >= record->correlated_record_index) {
            continue;
        }
        {
            COMTRACE_GRAPH_STATUS status = add_protocol_edge(graph,
                COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_RPC_CALL,
                node_indices[index],
                node_indices[record->correlated_record_index]);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                free(node_indices);
                return status;
            }
        }
    }
    free(node_indices);
    return COMTRACE_GRAPH_SUCCESS;
}

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_add_dde_timeline(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_DDE_TIMELINE *timeline,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *process_lifecycle
)
{
    size_t index;
    size_t *transaction_nodes;

    if (graph == NULL || timeline == NULL ||
        (timeline->record_count != 0U && timeline->records == NULL) ||
        (timeline->exchange_count != 0U && timeline->exchanges == NULL) ||
        (timeline->record_count == 0U && timeline->exchange_count != 0U)) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }
    if (timeline->record_count == 0U) {
        return COMTRACE_GRAPH_SUCCESS;
    }
    if (timeline->record_count > (size_t)-1 / sizeof(*transaction_nodes)) {
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }
    transaction_nodes = (size_t *)malloc(timeline->record_count * sizeof(*transaction_nodes));
    if (transaction_nodes == NULL) {
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }
    {
        COMTRACE_GRAPH_STATUS status = reserve_dde_timeline_capacity(graph, timeline);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            free(transaction_nodes);
            return status;
        }
    }
    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_DDE_TIMELINE_RECORD *record = &timeline->records[index];
        size_t process_index;
        size_t conversation_index = (size_t)-1;
        size_t transaction_index = (size_t)-1;
        size_t correlation_index;
        ULONGLONG generation = 0ULL;
        BOOL has_generation = FALSE;
        LONGLONG timestamp;
        COMTRACE_GRAPH_STATUS status;
        transaction_nodes[index] = (size_t)-1;

        if (record->process_id == 0U) {
            continue;
        }
        timestamp = (LONGLONG)(record->has_start ? record->start_timestamp :
            (record->has_opened ? record->opened_timestamp :
            (record->has_closed ? record->closed_timestamp :
            (record->has_completion ? record->completion_timestamp :
             record->callback_timestamp))));
        if (process_lifecycle != NULL) {
            has_generation = comtrace_process_lifecycle_resolve_generation(
                process_lifecycle, record->process_id, timestamp, &generation);
        }
        status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_PROCESS,
            record->process_id, 0U, NULL, 0ULL,
            generation, has_generation, &process_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            free(transaction_nodes);
            return status;
        }
        if (record->thread_id != 0U) {
            size_t thread_index;
            status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_THREAD,
                record->process_id, record->thread_id, NULL, 0ULL,
                generation, has_generation, &thread_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                free(transaction_nodes);
                return status;
            }
            status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD,
                process_index, thread_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                free(transaction_nodes);
                return status;
            }
        }
        if (record->conversation_id != 0ULL) {
            status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION,
                record->process_id, 0U, NULL, record->conversation_id,
                generation, has_generation, &conversation_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                free(transaction_nodes);
                return status;
            }
            status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_CONVERSATION,
                process_index, conversation_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                free(transaction_nodes);
                return status;
            }
            if (record->conversation_correlation_id != 0ULL) {
                status = add_protocol_node(graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION_CORRELATION,
                    0U, 0U, NULL, record->conversation_correlation_id, &correlation_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
                status = add_protocol_edge(graph,
                    COMTRACE_GRAPH_EDGE_DDE_CONVERSATION_CORRELATES_WITH,
                    conversation_index, correlation_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
            }
        }
        if (record->transaction_instance_id != 0ULL) {
            status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_DDE_TRANSACTION,
                record->process_id, 0U, NULL, record->transaction_instance_id,
                generation, has_generation, &transaction_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                free(transaction_nodes);
                return status;
            }
            transaction_nodes[index] = transaction_index;
            status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_TRANSACTION,
                process_index, transaction_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                free(transaction_nodes);
                return status;
            }
            if (conversation_index != (size_t)-1) {
                status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_IN_CONVERSATION,
                    transaction_index, conversation_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
            }
            if (record->thread_id != 0U) {
                size_t thread_index;
                status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_THREAD,
                    record->process_id, record->thread_id, NULL, 0ULL,
                    generation, has_generation, &thread_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
                status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD,
                    process_index, thread_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
                status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_THREAD_INITIATES_DDE_TRANSACTION,
                    thread_index, transaction_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
            }
            if (record->transaction_correlation_id != 0ULL) {
                status = add_protocol_node(graph, COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION,
                    0U, 0U, NULL, record->transaction_correlation_id, &correlation_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
                status = add_protocol_edge(graph,
                    COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_HAS_CORRELATION,
                    transaction_index, correlation_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
            }
        }
        if (record->has_callback && transaction_index == (size_t)-1) {
            size_t callback_index;

            status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_DDE_CALLBACK,
                record->process_id, record->thread_id, NULL,
                (ULONGLONG)index + 1ULL, generation, has_generation,
                &callback_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                free(transaction_nodes);
                return status;
            }
            transaction_nodes[index] = callback_index;
            status = add_protocol_edge(graph,
                COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_CALLBACK,
                process_index, callback_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                free(transaction_nodes);
                return status;
            }
            if (record->transaction_correlation_id != 0ULL) {
                status = add_protocol_node(graph,
                    COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION,
                    0U, 0U, NULL, record->transaction_correlation_id,
                    &correlation_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
                status = add_protocol_edge(graph,
                    COMTRACE_GRAPH_EDGE_DDE_CALLBACK_HAS_CORRELATION,
                    callback_index, correlation_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
            }
            if (record->thread_id != 0U) {
                size_t thread_index;
                status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_THREAD,
                    record->process_id, record->thread_id, NULL, 0ULL,
                    generation, has_generation, &thread_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
                status = add_protocol_edge(graph,
                    COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD,
                    process_index, thread_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
                status = add_protocol_edge(graph,
                    COMTRACE_GRAPH_EDGE_THREAD_RECEIVES_DDE_CALLBACK,
                    thread_index, callback_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    free(transaction_nodes);
                    return status;
                }
            }
        }
    }
    for (index = 0U; index < timeline->exchange_count; ++index) {
        const COMTRACE_DDE_EXCHANGE *exchange = &timeline->exchanges[index];
        size_t client;
        size_t server;
        COMTRACE_GRAPH_STATUS status;
        if (exchange->client_record_index >= timeline->record_count ||
            exchange->server_record_index >= timeline->record_count) {
            continue;
        }
        client = transaction_nodes[exchange->client_record_index];
        server = transaction_nodes[exchange->server_record_index];
        if (client == (size_t)-1 || server == (size_t)-1) {
            continue;
        }
        status = add_protocol_edge(graph,
            COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_EXCHANGES_WITH,
            client, server);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            free(transaction_nodes);
            return status;
        }
    }
    free(transaction_nodes);
    return COMTRACE_GRAPH_SUCCESS;
}

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_add_ole_timeline(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_OLE_TIMELINE *timeline,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *process_lifecycle
)
{
    size_t index;

    if (graph == NULL || timeline == NULL ||
        (timeline->record_count != 0U && timeline->records == NULL)) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }
    {
        COMTRACE_GRAPH_STATUS status = reserve_ole_timeline_capacity(graph, timeline);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }
    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_OLE_TIMELINE_RECORD *record = &timeline->records[index];
        size_t operation_index;
        size_t process_index;
        size_t thread_index;
        size_t activity_index = 0U;
        ULONGLONG generation = 0ULL;
        BOOL has_generation = FALSE;
        COMTRACE_GRAPH_STATUS status;

        if (record->process_id == 0U || (!record->has_start && !record->has_stop)) {
            continue;
        }
        if (process_lifecycle != NULL) {
            LONGLONG timestamp = (LONGLONG)(record->has_start
                ? record->start_timestamp
                : record->stop_timestamp);
            has_generation = comtrace_process_lifecycle_resolve_generation(
                process_lifecycle, record->process_id, timestamp, &generation);
        }
        status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_OLE_OPERATION,
            record->process_id, 0U,
            record->has_activity_id ? &record->activity_id : NULL,
            (ULONGLONG)index + 1ULL, generation, has_generation, &operation_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
        if (record->operation[0] != L'\0') {
            size_t label_length = 0U;
            while (label_length < _countof(record->operation) &&
                record->operation[label_length] != L'\0') {
                ++label_length;
            }
            if (label_length >= _countof(graph->nodes[operation_index].label)) {
                label_length = _countof(graph->nodes[operation_index].label) - 1U;
            }
            memcpy(
                graph->nodes[operation_index].label,
                record->operation,
                label_length * sizeof(wchar_t)
            );
            graph->nodes[operation_index].label[label_length] = L'\0';
        }
        if (record->has_start) {
            record_protocol_observation(
                &graph->nodes[operation_index],
                (LONGLONG)record->start_timestamp
            );
        }
        if (record->has_stop) {
            record_protocol_observation(
                &graph->nodes[operation_index],
                (LONGLONG)record->stop_timestamp
            );
        }

        status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_PROCESS,
            record->process_id, 0U, NULL, 0ULL,
            generation, has_generation, &process_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
        status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_OLE_OPERATION,
            process_index, operation_index);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
        if (record->thread_id != 0U) {
            status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_THREAD,
                record->process_id, record->thread_id, NULL, 0ULL,
                generation, has_generation, &thread_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
            status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD,
                process_index, thread_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
            status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_THREAD_INITIATES_OLE_OPERATION,
                thread_index, operation_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
        if (record->has_stop && record->stop_process_id != 0U) {
            size_t stop_process_index;
            ULONGLONG stop_generation = 0ULL;
            BOOL has_stop_generation = FALSE;
            if (process_lifecycle != NULL) {
                has_stop_generation = comtrace_process_lifecycle_resolve_generation(
                    process_lifecycle, record->stop_process_id,
                    (LONGLONG)record->stop_timestamp, &stop_generation);
            }
            status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_PROCESS,
                record->stop_process_id, 0U, NULL, 0ULL,
                stop_generation, has_stop_generation, &stop_process_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
            status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OBSERVES_OLE_OPERATION,
                stop_process_index, operation_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
            if (record->stop_thread_id != 0U) {
                size_t stop_thread_index;
                status = add_scoped_node(graph, COMTRACE_GRAPH_NODE_THREAD,
                    record->stop_process_id, record->stop_thread_id, NULL, 0ULL,
                    stop_generation, has_stop_generation, &stop_thread_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }
                status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD,
                    stop_process_index, stop_thread_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }
                status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_THREAD_COMPLETES_OLE_OPERATION,
                    stop_thread_index, operation_index);
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }
            }
        }
        if (record->has_activity_id) {
            status = add_protocol_node(graph, COMTRACE_GRAPH_NODE_ACTIVITY,
                0U, 0U, &record->activity_id, 0ULL, &activity_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
            status = add_protocol_edge(graph, COMTRACE_GRAPH_EDGE_OLE_OPERATION_HAS_ACTIVITY,
                operation_index, activity_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
        if (record->has_related_activity_id) {
            size_t related_activity_index;

            status = add_protocol_node(graph, COMTRACE_GRAPH_NODE_ACTIVITY,
                0U, 0U, &record->related_activity_id, 0ULL,
                &related_activity_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
            if (record->has_activity_id &&
                memcmp(
                    &record->activity_id,
                    &record->related_activity_id,
                    sizeof(GUID)
                ) != 0) {
                status = add_protocol_edge(
                    graph,
                    COMTRACE_GRAPH_EDGE_ACTIVITY_RELATED_TO,
                    activity_index,
                    related_activity_index
                );
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }
            }
        }
    }
    return COMTRACE_GRAPH_SUCCESS;
}

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_link_ole_data_objects(
    COMTRACE_RELATIONSHIP_GRAPH *graph
)
{
    size_t operation_index;

    if (graph == NULL || graph->node_count > graph->node_capacity ||
        graph->edge_count > graph->edge_capacity ||
        (graph->node_capacity != 0U && graph->nodes == NULL) ||
        (graph->edge_capacity != 0U && graph->edges == NULL)) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }
    for (operation_index = 0U; operation_index < graph->edge_count; ++operation_index) {
        if (graph->edges[operation_index].source_index >= graph->node_count ||
            graph->edges[operation_index].target_index >= graph->node_count) {
            return COMTRACE_GRAPH_INVALID_ARGUMENT;
        }
    }
    {
        size_t additional_edges = 0U;
        size_t index;
        for (index = 0U; index < graph->node_count; ++index) {
            if (graph->nodes[index].type == COMTRACE_GRAPH_NODE_OLE_OPERATION &&
                graph->nodes[index].has_guid &&
                !add_capacity_count(&additional_edges, 1U)) {
                return COMTRACE_GRAPH_ALLOCATION_FAILED;
            }
        }
        if (additional_edges != 0U) {
            COMTRACE_GRAPH_STATUS status = comtrace_relationship_graph_reserve(
                graph, 0U, additional_edges, 0U);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
    }
    for (operation_index = 0U; operation_index < graph->node_count; ++operation_index) {
        const COMTRACE_GRAPH_NODE *operation = &graph->nodes[operation_index];
        size_t match_index = (size_t)-1;
        size_t match_count = 0U;
        size_t edge_index;

        if (operation->type != COMTRACE_GRAPH_NODE_OLE_OPERATION ||
            !operation->has_guid) {
            continue;
        }
        for (edge_index = 0U; edge_index < graph->edge_count; ++edge_index) {
            const COMTRACE_GRAPH_EDGE *edge = &graph->edges[edge_index];
            const COMTRACE_GRAPH_NODE *call;
            const COMTRACE_GRAPH_NODE *object;
            size_t candidate_index;

            if (edge->type != COMTRACE_GRAPH_EDGE_CALL_USES_OBJECT) {
                continue;
            }
            call = &graph->nodes[edge->source_index];
            object = &graph->nodes[edge->target_index];
            if (call->type != COMTRACE_GRAPH_NODE_CALL ||
                !call->has_guid ||
                memcmp(&call->guid, &operation->guid, sizeof(GUID)) != 0 ||
                object->type != COMTRACE_GRAPH_NODE_COM_OBJECT ||
                !object->has_data_object_iid) {
                continue;
            }
            candidate_index = edge->target_index;
            if (match_index == (size_t)-1) {
                match_index = candidate_index;
                match_count = 1U;
            } else if (match_index != candidate_index) {
                match_count = 2U;
            }
        }
        for (edge_index = 0U; edge_index < graph->edge_count; ++edge_index) {
            const COMTRACE_GRAPH_EDGE *edge = &graph->edges[edge_index];
            const COMTRACE_GRAPH_NODE *activity;
            const COMTRACE_GRAPH_NODE *object;
            size_t candidate_index;

            if (edge->type != COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_HAS_ACTIVITY) {
                continue;
            }
            activity = &graph->nodes[edge->target_index];
            object = &graph->nodes[edge->source_index];
            if (activity->type != COMTRACE_GRAPH_NODE_ACTIVITY ||
                !activity->has_guid ||
                memcmp(&activity->guid, &operation->guid, sizeof(GUID)) != 0 ||
                object->type != COMTRACE_GRAPH_NODE_COM_LIFETIME_OBJECT ||
                !object->has_data_object_iid) {
                continue;
            }
            candidate_index = edge->source_index;
            if (match_index == (size_t)-1) {
                match_index = candidate_index;
                match_count = 1U;
            } else if (match_index != candidate_index) {
                match_count = 2U;
            }
        }
        if (match_count == 1U) {
            COMTRACE_GRAPH_STATUS status = add_protocol_edge(graph,
                COMTRACE_GRAPH_EDGE_OLE_OPERATION_USES_DATA_OBJECT,
                operation_index, match_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
    }
    return COMTRACE_GRAPH_SUCCESS;
}

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_link_rpc_com_calls(
    COMTRACE_RELATIONSHIP_GRAPH *graph
)
{
    size_t rpc_index;

    if (graph == NULL || graph->node_count > graph->node_capacity ||
        graph->edge_count > graph->edge_capacity ||
        (graph->node_capacity != 0U && graph->nodes == NULL) ||
        (graph->edge_capacity != 0U && graph->edges == NULL)) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }
    {
        size_t additional_edges = 0U;
        size_t index;
        for (index = 0U; index < graph->node_count; ++index) {
            const COMTRACE_GRAPH_NODE *node = &graph->nodes[index];
            if (node->type == COMTRACE_GRAPH_NODE_RPC_CALL &&
                node->has_guid && node->has_related_guid &&
                !add_capacity_count(&additional_edges, 1U)) {
                return COMTRACE_GRAPH_ALLOCATION_FAILED;
            }
        }
        if (additional_edges != 0U) {
            COMTRACE_GRAPH_STATUS status = comtrace_relationship_graph_reserve(
                graph, 0U, additional_edges, 0U);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
    }
    for (rpc_index = 0U; rpc_index < graph->node_count; ++rpc_index) {
        const COMTRACE_GRAPH_NODE *rpc = &graph->nodes[rpc_index];
        size_t match_index = (size_t)-1;
        size_t match_count = 0U;
        size_t call_index;

        if (rpc->type != COMTRACE_GRAPH_NODE_RPC_CALL ||
            !rpc->has_guid || !rpc->has_related_guid) {
            continue;
        }
        for (call_index = 0U; call_index < graph->node_count; ++call_index) {
            const COMTRACE_GRAPH_NODE *call = &graph->nodes[call_index];
            if (call->type != COMTRACE_GRAPH_NODE_CALL ||
                !call->has_guid || !call->has_related_guid ||
                memcmp(&call->guid, &rpc->guid, sizeof(GUID)) != 0 ||
                memcmp(&call->related_guid, &rpc->related_guid, sizeof(GUID)) != 0) {
                continue;
            }
            match_index = call_index;
            ++match_count;
        }
        if (match_count == 1U) {
            COMTRACE_GRAPH_STATUS status = add_protocol_edge(graph,
                COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_COM_CALL,
                rpc_index, match_index);
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
    }
    return COMTRACE_GRAPH_SUCCESS;
}
