#include "relationship_graph_internal.h"

#include <stdlib.h>
#include <string.h>

static int is_data_object_iid(const GUID *iid)
{
    static const GUID data_object_iid = {
        0x0000010E, 0x0000, 0x0000,
        {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}
    };

    return iid != NULL &&
        memcmp(iid, &data_object_iid, sizeof(data_object_iid)) == 0;
}

static int ensure_node_capacity(COMTRACE_RELATIONSHIP_GRAPH *graph)
{
    size_t capacity;
    COMTRACE_GRAPH_NODE *nodes;

    if (graph->node_count < graph->node_capacity) {
        return 1;
    }

    capacity = graph->node_capacity == 0U
        ? 16U
        : graph->node_capacity * 2U;

    if (capacity < graph->node_capacity ||
        capacity > (size_t)-1 / sizeof(*nodes)) {
        return 0;
    }

    nodes = (COMTRACE_GRAPH_NODE *)realloc(
        graph->nodes,
        capacity * sizeof(*nodes)
    );
    if (nodes == NULL) {
        return 0;
    }

    graph->nodes = nodes;
    graph->node_capacity = capacity;
    return 1;
}

static int ensure_edge_capacity(COMTRACE_RELATIONSHIP_GRAPH *graph)
{
    size_t capacity;
    COMTRACE_GRAPH_EDGE *edges;

    if (graph->edge_count < graph->edge_capacity) {
        return 1;
    }

    capacity = graph->edge_capacity == 0U
        ? 32U
        : graph->edge_capacity * 2U;

    if (capacity < graph->edge_capacity ||
        capacity > (size_t)-1 / sizeof(*edges)) {
        return 0;
    }

    edges = (COMTRACE_GRAPH_EDGE *)realloc(
        graph->edges,
        capacity * sizeof(*edges)
    );
    if (edges == NULL) {
        return 0;
    }

    graph->edges = edges;
    graph->edge_capacity = capacity;
    return 1;
}

static int same_node(
    const COMTRACE_GRAPH_NODE *left,
    COMTRACE_GRAPH_NODE_TYPE type,
    DWORD process_id,
    DWORD thread_id,
    const GUID *guid,
    ULONGLONG value,
    ULONGLONG process_generation,
    BOOL has_process_generation
)
{
    if (left->type != type) {
        return 0;
    }

    switch (type) {
    case COMTRACE_GRAPH_NODE_PROCESS:
        return left->process_id == process_id &&
               left->has_process_generation == has_process_generation &&
               (!has_process_generation ||
                left->process_generation == process_generation);
    case COMTRACE_GRAPH_NODE_THREAD:
        return left->process_id == process_id &&
               left->thread_id == thread_id &&
               left->has_process_generation == has_process_generation &&
               (!has_process_generation ||
                left->process_generation == process_generation);
    case COMTRACE_GRAPH_NODE_ACTIVITY:
    case COMTRACE_GRAPH_NODE_CLSID:
    case COMTRACE_GRAPH_NODE_IID:
    case COMTRACE_GRAPH_NODE_IPID:
    case COMTRACE_GRAPH_NODE_RPC_INTERFACE:
        return left->has_guid && guid != NULL &&
               memcmp(&left->guid, guid, sizeof(GUID)) == 0;
    case COMTRACE_GRAPH_NODE_CALL:
        return left->value == value;
    case COMTRACE_GRAPH_NODE_COM_OBJECT:
        return left->process_id == process_id &&
               left->value == value &&
               left->has_process_generation == has_process_generation &&
               (!has_process_generation ||
                left->process_generation == process_generation);
    case COMTRACE_GRAPH_NODE_COM_LIFETIME_OBJECT:
        return left->process_id == process_id &&
               left->value == value &&
               left->has_process_generation == has_process_generation &&
               (!has_process_generation ||
                left->process_generation == process_generation) &&
               left->has_guid == (guid != NULL) &&
               (!left->has_guid ||
                memcmp(&left->guid, guid, sizeof(GUID)) == 0);
    case COMTRACE_GRAPH_NODE_RPC_CALL:
    case COMTRACE_GRAPH_NODE_OLE_OPERATION:
        return left->process_id == process_id &&
               left->value == value &&
               left->has_process_generation == has_process_generation &&
               (!has_process_generation ||
                left->process_generation == process_generation) &&
               left->has_guid == (guid != NULL) &&
               (!left->has_guid ||
                memcmp(&left->guid, guid, sizeof(GUID)) == 0);
    case COMTRACE_GRAPH_NODE_DDE_CONVERSATION:
    case COMTRACE_GRAPH_NODE_DDE_TRANSACTION:
        return left->process_id == process_id &&
               left->value == value &&
               left->has_process_generation == has_process_generation &&
               (!has_process_generation ||
                left->process_generation == process_generation);
    case COMTRACE_GRAPH_NODE_DDE_CONVERSATION_CORRELATION:
    case COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION:
        return left->value == value;
    case COMTRACE_GRAPH_NODE_DDE_CALLBACK:
        return left->process_id == process_id &&
               left->thread_id == thread_id &&
               left->value == value &&
               left->has_process_generation == has_process_generation &&
               (!has_process_generation ||
                left->process_generation == process_generation);
    default:
        return 0;
    }
}

static int is_valid_node_type(COMTRACE_GRAPH_NODE_TYPE type)
{
    switch (type) {
    case COMTRACE_GRAPH_NODE_PROCESS:
    case COMTRACE_GRAPH_NODE_THREAD:
    case COMTRACE_GRAPH_NODE_ACTIVITY:
    case COMTRACE_GRAPH_NODE_CALL:
    case COMTRACE_GRAPH_NODE_COM_OBJECT:
    case COMTRACE_GRAPH_NODE_COM_LIFETIME_OBJECT:
    case COMTRACE_GRAPH_NODE_CLSID:
    case COMTRACE_GRAPH_NODE_IID:
    case COMTRACE_GRAPH_NODE_IPID:
    case COMTRACE_GRAPH_NODE_RPC_CALL:
    case COMTRACE_GRAPH_NODE_RPC_INTERFACE:
    case COMTRACE_GRAPH_NODE_DDE_CONVERSATION:
    case COMTRACE_GRAPH_NODE_DDE_TRANSACTION:
    case COMTRACE_GRAPH_NODE_DDE_CONVERSATION_CORRELATION:
    case COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION:
    case COMTRACE_GRAPH_NODE_OLE_OPERATION:
    case COMTRACE_GRAPH_NODE_DDE_CALLBACK:
        return 1;
    default:
        return 0;
    }
}

static int is_valid_edge_type(COMTRACE_GRAPH_EDGE_TYPE type)
{
    switch (type) {
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD:
    case COMTRACE_GRAPH_EDGE_PROCESS_CALLS_PROCESS:
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_CALL:
    case COMTRACE_GRAPH_EDGE_CALL_TARGETS_THREAD:
    case COMTRACE_GRAPH_EDGE_THREAD_HAS_ACTIVITY:
    case COMTRACE_GRAPH_EDGE_ACTIVITY_RELATED_TO:
    case COMTRACE_GRAPH_EDGE_CALL_HAS_ACTIVITY:
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_OBJECT:
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_LIFETIME_OBJECT:
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_HAS_CLSID:
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_EXPOSES_IID:
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_HAS_ACTIVITY:
    case COMTRACE_GRAPH_EDGE_CALL_USES_OBJECT:
    case COMTRACE_GRAPH_EDGE_OBJECT_HAS_CLSID:
    case COMTRACE_GRAPH_EDGE_OBJECT_HAS_IPID:
    case COMTRACE_GRAPH_EDGE_IPID_SUPPORTS_IID:
    case COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_MAPS_TO_NATIVE_OBJECT:
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_RPC_CALL:
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_RPC_CALL:
    case COMTRACE_GRAPH_EDGE_RPC_CALL_HAS_ACTIVITY:
    case COMTRACE_GRAPH_EDGE_RPC_CALL_USES_INTERFACE:
    case COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_RPC_CALL:
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_CONVERSATION:
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_TRANSACTION:
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_DDE_TRANSACTION:
    case COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_IN_CONVERSATION:
    case COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_HAS_CORRELATION:
    case COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_EXCHANGES_WITH:
    case COMTRACE_GRAPH_EDGE_DDE_CONVERSATION_CORRELATES_WITH:
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_OLE_OPERATION:
    case COMTRACE_GRAPH_EDGE_THREAD_INITIATES_OLE_OPERATION:
    case COMTRACE_GRAPH_EDGE_OLE_OPERATION_HAS_ACTIVITY:
    case COMTRACE_GRAPH_EDGE_OBJECT_EXPOSES_IID:
    case COMTRACE_GRAPH_EDGE_OLE_OPERATION_USES_DATA_OBJECT:
    case COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_COM_CALL:
    case COMTRACE_GRAPH_EDGE_PROCESS_COMPLETES_RPC_CALL:
    case COMTRACE_GRAPH_EDGE_THREAD_COMPLETES_RPC_CALL:
    case COMTRACE_GRAPH_EDGE_PROCESS_OBSERVES_OLE_OPERATION:
    case COMTRACE_GRAPH_EDGE_THREAD_COMPLETES_OLE_OPERATION:
    case COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_CALLBACK:
    case COMTRACE_GRAPH_EDGE_THREAD_RECEIVES_DDE_CALLBACK:
    case COMTRACE_GRAPH_EDGE_DDE_CALLBACK_HAS_CORRELATION:
        return 1;
    default:
        return 0;
    }
}

static int node_type_requires_guid(COMTRACE_GRAPH_NODE_TYPE type)
{
    switch (type) {
    case COMTRACE_GRAPH_NODE_ACTIVITY:
    case COMTRACE_GRAPH_NODE_CLSID:
    case COMTRACE_GRAPH_NODE_IID:
    case COMTRACE_GRAPH_NODE_IPID:
    case COMTRACE_GRAPH_NODE_RPC_INTERFACE:
        return 1;
    default:
        return 0;
    }
}

static ULONGLONG hash_data(ULONGLONG hash, const void *data, size_t size)
{
    const unsigned char *bytes = (const unsigned char *)data;
    size_t index;
    for (index = 0U; index < size; ++index) {
        hash ^= (ULONGLONG)bytes[index];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static int is_indexed_node_type(COMTRACE_GRAPH_NODE_TYPE type)
{
    switch (type) {
    case COMTRACE_GRAPH_NODE_PROCESS:
    case COMTRACE_GRAPH_NODE_THREAD:
    case COMTRACE_GRAPH_NODE_ACTIVITY:
    case COMTRACE_GRAPH_NODE_CALL:
    case COMTRACE_GRAPH_NODE_COM_OBJECT:
    case COMTRACE_GRAPH_NODE_COM_LIFETIME_OBJECT:
    case COMTRACE_GRAPH_NODE_CLSID:
    case COMTRACE_GRAPH_NODE_IID:
    case COMTRACE_GRAPH_NODE_IPID:
        return 1;
    default:
        return 0;
    }
}

static ULONGLONG hash_node_key(
    COMTRACE_GRAPH_NODE_TYPE type,
    DWORD process_id,
    DWORD thread_id,
    const GUID *guid,
    ULONGLONG value,
    ULONGLONG process_generation,
    BOOL has_process_generation
)
{
    ULONGLONG hash = 14695981039346656037ULL;
    hash = hash_data(hash, &type, sizeof(type));

    switch (type) {
    case COMTRACE_GRAPH_NODE_PROCESS:
        hash = hash_data(hash, &process_id, sizeof(process_id));
        hash = hash_data(hash, &has_process_generation, sizeof(has_process_generation));
        if (has_process_generation) {
            hash = hash_data(hash, &process_generation, sizeof(process_generation));
        }
        break;
    case COMTRACE_GRAPH_NODE_THREAD:
        hash = hash_data(hash, &process_id, sizeof(process_id));
        hash = hash_data(hash, &thread_id, sizeof(thread_id));
        hash = hash_data(hash, &has_process_generation, sizeof(has_process_generation));
        if (has_process_generation) {
            hash = hash_data(hash, &process_generation, sizeof(process_generation));
        }
        break;
    case COMTRACE_GRAPH_NODE_ACTIVITY:
    case COMTRACE_GRAPH_NODE_CLSID:
    case COMTRACE_GRAPH_NODE_IID:
    case COMTRACE_GRAPH_NODE_IPID:
        if (guid != NULL) {
            hash = hash_data(hash, guid, sizeof(*guid));
        }
        break;
    case COMTRACE_GRAPH_NODE_CALL:
        hash = hash_data(hash, &value, sizeof(value));
        break;
    case COMTRACE_GRAPH_NODE_COM_OBJECT:
        hash = hash_data(hash, &process_id, sizeof(process_id));
        hash = hash_data(hash, &value, sizeof(value));
        hash = hash_data(hash, &has_process_generation, sizeof(has_process_generation));
        if (has_process_generation) {
            hash = hash_data(hash, &process_generation, sizeof(process_generation));
        }
        break;
    case COMTRACE_GRAPH_NODE_COM_LIFETIME_OBJECT:
        hash = hash_data(hash, &process_id, sizeof(process_id));
        hash = hash_data(hash, &value, sizeof(value));
        hash = hash_data(hash, &has_process_generation, sizeof(has_process_generation));
        if (has_process_generation) {
            hash = hash_data(hash, &process_generation, sizeof(process_generation));
        }
        {
            BOOL has_guid = guid != NULL;
            hash = hash_data(hash, &has_guid, sizeof(has_guid));
        }
        if (guid != NULL) {
            hash = hash_data(hash, guid, sizeof(*guid));
        }
        break;
    default:
        break;
    }
    return hash;
}

static ULONGLONG hash_graph_node(const COMTRACE_GRAPH_NODE *node)
{
    return hash_node_key(
        node->type,
        node->process_id,
        node->thread_id,
        node->has_guid ? &node->guid : NULL,
        node->value,
        node->process_generation,
        node->has_process_generation
    );
}

static size_t find_node_index(
    const COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_NODE_TYPE type,
    DWORD process_id,
    DWORD thread_id,
    const GUID *guid,
    ULONGLONG value,
    ULONGLONG process_generation,
    BOOL has_process_generation
)
{
    size_t slot;
    size_t searched;
    ULONGLONG hash;

    if (!is_indexed_node_type(type)) {
        for (searched = 0U; searched < graph->node_count; ++searched) {
            if (same_node(&graph->nodes[searched], type, process_id,
                    thread_id, guid, value, process_generation,
                    has_process_generation)) {
                return searched;
            }
        }
        return (size_t)-1;
    }
    if (graph->node_index_capacity == 0U) {
        return (size_t)-1;
    }

    hash = hash_node_key(type, process_id, thread_id, guid, value,
        process_generation, has_process_generation);
    slot = (size_t)(hash & (ULONGLONG)(graph->node_index_capacity - 1U));

    for (searched = 0U; searched < graph->node_index_capacity; ++searched) {
        size_t entry = graph->node_index_slots[slot];
        if (entry == 0U) {
            return (size_t)-1;
        }
        if (same_node(&graph->nodes[entry - 1U], type, process_id,
                thread_id, guid, value, process_generation,
                has_process_generation)) {
            return entry - 1U;
        }
        slot = (slot + 1U) & (graph->node_index_capacity - 1U);
    }
    return (size_t)-1;
}

static int rebuild_node_index(COMTRACE_RELATIONSHIP_GRAPH *graph, size_t capacity)
{
    size_t *slots;
    size_t index;
    size_t count = 0U;

    if (capacity < 2U || capacity > (size_t)-1 / sizeof(*slots)) {
        return 0;
    }
    slots = (size_t *)calloc(capacity, sizeof(*slots));
    if (slots == NULL) {
        return 0;
    }

    for (index = 0U; index < graph->node_count; ++index) {
        const COMTRACE_GRAPH_NODE *node = &graph->nodes[index];
        size_t slot;
        if (!is_indexed_node_type(node->type)) {
            continue;
        }
        slot = (size_t)(hash_graph_node(node) & (ULONGLONG)(capacity - 1U));
        while (slots[slot] != 0U) {
            slot = (slot + 1U) & (capacity - 1U);
        }
        slots[slot] = index + 1U;
        ++count;
    }

    free(graph->node_index_slots);
    graph->node_index_slots = slots;
    graph->node_index_capacity = capacity;
    graph->node_index_count = count;
    return 1;
}

static int ensure_node_index_capacity(COMTRACE_RELATIONSHIP_GRAPH *graph)
{
    size_t capacity;
    if (graph->node_index_capacity != 0U &&
        graph->node_index_count < graph->node_index_capacity / 2U) {
        return 1;
    }
    if (graph->node_index_capacity == 0U) {
        capacity = 32U;
    } else {
        capacity = graph->node_index_capacity * 2U;
        if (capacity < graph->node_index_capacity) {
            return 0;
        }
    }
    return rebuild_node_index(graph, capacity);
}

static void insert_node_index(COMTRACE_RELATIONSHIP_GRAPH *graph, size_t index)
{
    const COMTRACE_GRAPH_NODE *node = &graph->nodes[index];
    size_t slot = (size_t)(hash_graph_node(node) &
        (ULONGLONG)(graph->node_index_capacity - 1U));
    while (graph->node_index_slots[slot] != 0U) {
        slot = (slot + 1U) & (graph->node_index_capacity - 1U);
    }
    graph->node_index_slots[slot] = index + 1U;
    ++graph->node_index_count;
}

static ULONGLONG hash_edge_key(
    COMTRACE_GRAPH_EDGE_TYPE type,
    size_t source_index,
    size_t target_index
)
{
    ULONGLONG hash = 14695981039346656037ULL;
    hash = hash_data(hash, &type, sizeof(type));
    hash = hash_data(hash, &source_index, sizeof(source_index));
    hash = hash_data(hash, &target_index, sizeof(target_index));
    return hash;
}

static size_t find_edge_index(
    const COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_EDGE_TYPE type,
    size_t source_index,
    size_t target_index
)
{
    size_t slot;
    size_t searched;
    ULONGLONG hash;
    if (graph->edge_index_capacity == 0U) {
        return (size_t)-1;
    }
    hash = hash_edge_key(type, source_index, target_index);
    slot = (size_t)(hash & (ULONGLONG)(graph->edge_index_capacity - 1U));

    for (searched = 0U; searched < graph->edge_index_capacity; ++searched) {
        size_t entry = graph->edge_index_slots[slot];
        if (entry == 0U) {
            return (size_t)-1;
        }
        {
            const COMTRACE_GRAPH_EDGE *edge = &graph->edges[entry - 1U];
            if (edge->type == type &&
                edge->source_index == source_index &&
                edge->target_index == target_index) {
                return entry - 1U;
            }
        }
        slot = (slot + 1U) & (graph->edge_index_capacity - 1U);
    }
    return (size_t)-1;
}

static int rebuild_edge_index(COMTRACE_RELATIONSHIP_GRAPH *graph, size_t capacity)
{
    size_t *slots;
    size_t index;
    if (capacity < 2U || capacity > (size_t)-1 / sizeof(*slots)) {
        return 0;
    }
    slots = (size_t *)calloc(capacity, sizeof(*slots));
    if (slots == NULL) {
        return 0;
    }
    for (index = 0U; index < graph->edge_count; ++index) {
        const COMTRACE_GRAPH_EDGE *edge = &graph->edges[index];
        size_t slot = (size_t)(hash_edge_key(edge->type, edge->source_index,
            edge->target_index) & (ULONGLONG)(capacity - 1U));
        while (slots[slot] != 0U) {
            slot = (slot + 1U) & (capacity - 1U);
        }
        slots[slot] = index + 1U;
    }
    free(graph->edge_index_slots);
    graph->edge_index_slots = slots;
    graph->edge_index_capacity = capacity;
    graph->edge_index_count = graph->edge_count;
    return 1;
}

static int ensure_edge_index_capacity(COMTRACE_RELATIONSHIP_GRAPH *graph)
{
    size_t capacity;
    if (graph->edge_index_capacity != 0U &&
        graph->edge_index_count < graph->edge_index_capacity / 2U) {
        return 1;
    }
    if (graph->edge_index_capacity == 0U) {
        capacity = 32U;
    } else {
        capacity = graph->edge_index_capacity * 2U;
        if (capacity < graph->edge_index_capacity) {
            return 0;
        }
    }
    return rebuild_edge_index(graph, capacity);
}

static void insert_edge_index(COMTRACE_RELATIONSHIP_GRAPH *graph, size_t index)
{
    const COMTRACE_GRAPH_EDGE *edge = &graph->edges[index];
    size_t slot = (size_t)(hash_edge_key(edge->type, edge->source_index,
        edge->target_index) & (ULONGLONG)(graph->edge_index_capacity - 1U));
    while (graph->edge_index_slots[slot] != 0U) {
        slot = (slot + 1U) & (graph->edge_index_capacity - 1U);
    }
    graph->edge_index_slots[slot] = index + 1U;
    ++graph->edge_index_count;
}

static int reserve_node_array(COMTRACE_RELATIONSHIP_GRAPH *graph, size_t required)
{
    size_t capacity = graph->node_capacity;
    COMTRACE_GRAPH_NODE *nodes;

    if (required <= capacity) {
        return 1;
    }
    if (capacity == 0U) {
        capacity = 16U;
    }
    while (capacity < required) {
        if (capacity > (size_t)-1 / 2U) {
            capacity = required;
            break;
        }
        capacity *= 2U;
    }
    if (capacity > (size_t)-1 / sizeof(*nodes)) {
        return 0;
    }
    nodes = (COMTRACE_GRAPH_NODE *)realloc(graph->nodes, capacity * sizeof(*nodes));
    if (nodes == NULL) {
        return 0;
    }
    graph->nodes = nodes;
    graph->node_capacity = capacity;
    return 1;
}

static int reserve_edge_array(COMTRACE_RELATIONSHIP_GRAPH *graph, size_t required)
{
    size_t capacity = graph->edge_capacity;
    COMTRACE_GRAPH_EDGE *edges;

    if (required <= capacity) {
        return 1;
    }
    if (capacity == 0U) {
        capacity = 32U;
    }
    while (capacity < required) {
        if (capacity > (size_t)-1 / 2U) {
            capacity = required;
            break;
        }
        capacity *= 2U;
    }
    if (capacity > (size_t)-1 / sizeof(*edges)) {
        return 0;
    }
    edges = (COMTRACE_GRAPH_EDGE *)realloc(graph->edges, capacity * sizeof(*edges));
    if (edges == NULL) {
        return 0;
    }
    graph->edges = edges;
    graph->edge_capacity = capacity;
    return 1;
}

static int reserve_node_index_entries(COMTRACE_RELATIONSHIP_GRAPH *graph, size_t required)
{
    size_t capacity = graph->node_index_capacity;

    if (required == 0U || (capacity != 0U && required < capacity / 2U)) {
        return 1;
    }
    if (capacity == 0U) {
        capacity = 32U;
    }
    while (required >= capacity / 2U) {
        if (capacity > (size_t)-1 / 2U) {
            return 0;
        }
        capacity *= 2U;
    }
    return rebuild_node_index(graph, capacity);
}

static int reserve_edge_index_entries(COMTRACE_RELATIONSHIP_GRAPH *graph, size_t required)
{
    size_t capacity = graph->edge_index_capacity;

    if (required == 0U || (capacity != 0U && required < capacity / 2U)) {
        return 1;
    }
    if (capacity == 0U) {
        capacity = 32U;
    }
    while (required >= capacity / 2U) {
        if (capacity > (size_t)-1 / 2U) {
            return 0;
        }
        capacity *= 2U;
    }
    return rebuild_edge_index(graph, capacity);
}

#ifdef COMTRACE_RELATIONSHIP_GRAPH_TESTING
static int fail_next_reserve;

void comtrace_relationship_graph_test_fail_next_reserve(void)
{
    fail_next_reserve = 1;
}
#endif

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_reserve(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    size_t additional_nodes,
    size_t additional_edges,
    size_t additional_indexed_nodes
)
{
    size_t required_nodes;
    size_t required_edges;
    size_t required_node_indexes;
    size_t required_edge_indexes;

    if (graph == NULL || graph->node_count > graph->node_capacity ||
        graph->edge_count > graph->edge_capacity ||
        (graph->node_capacity != 0U && graph->nodes == NULL) ||
        (graph->edge_capacity != 0U && graph->edges == NULL) ||
        graph->node_index_count > graph->node_count ||
        graph->edge_index_count > graph->edge_count ||
        (graph->node_index_count != 0U && graph->node_index_capacity == 0U) ||
        (graph->edge_index_count != 0U && graph->edge_index_capacity == 0U) ||
        (graph->node_index_capacity != 0U && graph->node_index_slots == NULL) ||
        (graph->edge_index_capacity != 0U && graph->edge_index_slots == NULL)) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }
#ifdef COMTRACE_RELATIONSHIP_GRAPH_TESTING
    if (fail_next_reserve) {
        fail_next_reserve = 0;
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }
#endif
    if (additional_nodes > (size_t)-1 - graph->node_count ||
        additional_edges > (size_t)-1 - graph->edge_count ||
        additional_indexed_nodes > (size_t)-1 - graph->node_index_count ||
        additional_edges > (size_t)-1 - graph->edge_index_count) {
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }
    required_nodes = graph->node_count + additional_nodes;
    required_edges = graph->edge_count + additional_edges;
    required_node_indexes = graph->node_index_count + additional_indexed_nodes;
    required_edge_indexes = graph->edge_index_count + additional_edges;

    if (!reserve_node_array(graph, required_nodes) ||
        !reserve_edge_array(graph, required_edges) ||
        !reserve_node_index_entries(graph, required_node_indexes) ||
        !reserve_edge_index_entries(graph, required_edge_indexes)) {
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }
    return COMTRACE_GRAPH_SUCCESS;
}

static COMTRACE_GRAPH_STATUS add_node_with_generation(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_NODE_TYPE type,
    DWORD process_id,
    DWORD thread_id,
    const GUID *guid,
    ULONGLONG value,
    ULONGLONG process_generation,
    BOOL has_process_generation,
    size_t *index
)
{
    size_t current;
    COMTRACE_GRAPH_NODE *node;

    if (graph == NULL || index == NULL || !is_valid_node_type(type) ||
        (node_type_requires_guid(type) && guid == NULL)) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }
    has_process_generation = has_process_generation ? TRUE : FALSE;

    current = find_node_index(
        graph,
        type,
        process_id,
        thread_id,
        guid,
        value,
        process_generation,
        has_process_generation
    );
    if (current != (size_t)-1) {
        *index = current;
        return COMTRACE_GRAPH_SUCCESS;
    }

    if (!ensure_node_capacity(graph) ||
        (is_indexed_node_type(type) && !ensure_node_index_capacity(graph))) {
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }

    current = graph->node_count;
    node = &graph->nodes[current];
    ZeroMemory(node, sizeof(*node));
    node->type = type;
    node->process_id = process_id;
    node->thread_id = thread_id;
    node->process_generation = process_generation;
    node->has_process_generation = has_process_generation;
    node->value = value;

    if (guid != NULL) {
        node->guid = *guid;
        node->has_guid = TRUE;
    }

    ++graph->node_count;
    if (is_indexed_node_type(type)) {
        insert_node_index(graph, current);
    }
    *index = current;
    return COMTRACE_GRAPH_SUCCESS;
}

static COMTRACE_GRAPH_STATUS add_node(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_NODE_TYPE type,
    DWORD process_id,
    DWORD thread_id,
    const GUID *guid,
    ULONGLONG value,
    size_t *index
)
{
    return add_node_with_generation(
        graph,
        type,
        process_id,
        thread_id,
        guid,
        value,
        0ULL,
        FALSE,
        index
    );
}

static COMTRACE_GRAPH_STATUS add_edge(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_EDGE_TYPE type,
    size_t source_index,
    size_t target_index
)
{
    size_t current;
    COMTRACE_GRAPH_EDGE *edge;

    if (!is_valid_edge_type(type) ||
        source_index >= graph->node_count ||
        target_index >= graph->node_count) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }

    current = find_edge_index(graph, type, source_index, target_index);
    if (current != (size_t)-1) {
        return COMTRACE_GRAPH_SUCCESS;
    }

    if (!ensure_edge_capacity(graph) || !ensure_edge_index_capacity(graph)) {
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }

    edge = &graph->edges[graph->edge_count];
    edge->type = type;
    edge->source_index = source_index;
    edge->target_index = target_index;
    ++graph->edge_count;
    insert_edge_index(graph, graph->edge_count - 1U);
    return COMTRACE_GRAPH_SUCCESS;
}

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
)
{
    if (graph == NULL || index == NULL) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }

    return add_node_with_generation(
        graph,
        type,
        process_id,
        thread_id,
        guid,
        value,
        process_generation,
        has_process_generation,
        index
    );
}

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_add_protocol_edge(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_EDGE_TYPE type,
    size_t source_index,
    size_t target_index
)
{
    if (graph == NULL) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }

    return add_edge(graph, type, source_index, target_index);
}

static COMTRACE_GRAPH_STATUS add_process_with_generation(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    DWORD process_id,
    ULONGLONG process_generation,
    BOOL has_process_generation,
    size_t *index
)
{
    return add_node_with_generation(
        graph,
        COMTRACE_GRAPH_NODE_PROCESS,
        process_id,
        0U,
        NULL,
        0ULL,
        process_generation,
        has_process_generation,
        index
    );
}

static COMTRACE_GRAPH_STATUS add_thread_with_generation(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    DWORD process_id,
    DWORD thread_id,
    ULONGLONG process_generation,
    BOOL has_process_generation,
    size_t *index
)
{
    size_t process_index;
    COMTRACE_GRAPH_STATUS status;

    status = add_process_with_generation(
        graph,
        process_id,
        process_generation,
        has_process_generation,
        &process_index
    );
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }

    status = add_node_with_generation(
        graph,
        COMTRACE_GRAPH_NODE_THREAD,
        process_id,
        thread_id,
        NULL,
        0ULL,
        process_generation,
        has_process_generation,
        index
    );
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }

    return add_edge(
        graph,
        COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD,
        process_index,
        *index
    );
}

static void resolve_identity_process_generation(
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *process_lifecycle,
    const COMTRACE_COM_OBJECT_IDENTITY *identity,
    DWORD process_id,
    ULONGLONG *generation,
    BOOL *has_generation
)
{
    *generation = 0ULL;
    *has_generation = FALSE;

    if (process_lifecycle == NULL ||
        identity == NULL ||
        !identity->has_timestamp ||
        process_id == 0U) {
        return;
    }

    *has_generation = comtrace_process_lifecycle_resolve_generation(
        process_lifecycle,
        process_id,
        identity->timestamp,
        generation
    );
}

static void record_identity_observation(
    COMTRACE_GRAPH_NODE *node,
    const COMTRACE_COM_OBJECT_IDENTITY *identity
)
{
    if (node == NULL || identity == NULL) {
        return;
    }

    if (node->observation_count != (ULONGLONG)-1) {
        ++node->observation_count;
    }

    if (!identity->has_timestamp) {
        return;
    }

    if (!node->has_observed_timestamp) {
        node->first_seen_timestamp = identity->timestamp;
        node->last_seen_timestamp = identity->timestamp;
        node->has_observed_timestamp = TRUE;
        return;
    }

    if (identity->timestamp < node->first_seen_timestamp) {
        node->first_seen_timestamp = identity->timestamp;
    }

    if (identity->timestamp > node->last_seen_timestamp) {
        node->last_seen_timestamp = identity->timestamp;
    }
}

static COMTRACE_GRAPH_STATUS add_call_relationship(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_COM_OBJECT_IDENTITY *identity,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *process_lifecycle
)
{
    DWORD caller_process_id = 0U;
    DWORD caller_thread_id = 0U;
    DWORD target_process_id = 0U;
    DWORD target_thread_id = 0U;
    DWORD event_process_id;
    DWORD event_thread_id;
    ULONGLONG caller_generation = 0ULL;
    ULONGLONG target_generation = 0ULL;
    BOOL has_caller_generation = FALSE;
    BOOL has_target_generation = FALSE;
    size_t call_index;
    size_t caller_process_index = (size_t)-1;
    size_t caller_thread_index = (size_t)-1;
    size_t target_process_index = (size_t)-1;
    size_t target_thread_index = (size_t)-1;
    COMTRACE_GRAPH_STATUS status;

    if (!identity->has_call_trace_id) {
        return COMTRACE_GRAPH_SUCCESS;
    }

    event_process_id = identity->has_process_id ? identity->process_id : 0U;
    event_thread_id = identity->has_thread_id ? identity->thread_id : 0U;

    if (identity->has_source_process_id && identity->source_process_id != 0U &&
        identity->has_target_process_id && identity->target_process_id != 0U) {
        caller_process_id = identity->source_process_id;
        target_process_id = identity->target_process_id;
        caller_thread_id = identity->has_source_thread_id
            ? identity->source_thread_id
            : 0U;
        target_thread_id = identity->has_target_thread_id
            ? identity->target_thread_id
            : 0U;

        if (caller_thread_id == 0U && event_process_id == caller_process_id) {
            caller_thread_id = event_thread_id;
        }

        if (target_thread_id == 0U && event_process_id == target_process_id) {
            target_thread_id = event_thread_id;
        }
    } else if (identity->has_target_process_id && identity->target_process_id != 0U) {
        caller_process_id = event_process_id;
        caller_thread_id = event_thread_id;
        target_process_id = identity->target_process_id;
        target_thread_id = identity->has_target_thread_id
            ? identity->target_thread_id
            : 0U;
    } else if (identity->has_source_process_id && identity->source_process_id != 0U) {
        caller_process_id = identity->source_process_id;
        caller_thread_id = identity->has_source_thread_id
            ? identity->source_thread_id
            : 0U;
        target_process_id = event_process_id;
        target_thread_id = event_thread_id;
    } else {
        caller_process_id = event_process_id;
        caller_thread_id = event_thread_id;
    }

    resolve_identity_process_generation(
        process_lifecycle,
        identity,
        caller_process_id,
        &caller_generation,
        &has_caller_generation
    );
    resolve_identity_process_generation(
        process_lifecycle,
        identity,
        target_process_id,
        &target_generation,
        &has_target_generation
    );

    status = add_node(
        graph,
        COMTRACE_GRAPH_NODE_CALL,
        0U,
        0U,
        NULL,
        identity->call_trace_id,
        &call_index
    );
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }

    if (caller_process_id != 0U) {
        status = add_process_with_generation(
            graph,
            caller_process_id,
            caller_generation,
            has_caller_generation,
            &caller_process_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }

        if (caller_thread_id != 0U) {
            status = add_thread_with_generation(
                graph,
                caller_process_id,
                caller_thread_id,
                caller_generation,
                has_caller_generation,
                &caller_thread_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
    }

    if (target_process_id != 0U) {
        status = add_process_with_generation(
            graph,
            target_process_id,
            target_generation,
            has_target_generation,
            &target_process_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }

        if (target_thread_id != 0U) {
            status = add_thread_with_generation(
                graph,
                target_process_id,
                target_thread_id,
                target_generation,
                has_target_generation,
                &target_thread_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
    }

    if (caller_process_index != (size_t)-1 &&
        target_process_index != (size_t)-1) {
        status = add_edge(
            graph,
            COMTRACE_GRAPH_EDGE_PROCESS_CALLS_PROCESS,
            caller_process_index,
            target_process_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    if (caller_thread_index != (size_t)-1) {
        status = add_edge(
            graph,
            COMTRACE_GRAPH_EDGE_THREAD_INITIATES_CALL,
            caller_thread_index,
            call_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    if (target_thread_index != (size_t)-1) {
        status = add_edge(
            graph,
            COMTRACE_GRAPH_EDGE_CALL_TARGETS_THREAD,
            call_index,
            target_thread_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    return COMTRACE_GRAPH_SUCCESS;
}

void comtrace_relationship_graph_init(COMTRACE_RELATIONSHIP_GRAPH *graph)
{
    if (graph != NULL) {
        ZeroMemory(graph, sizeof(*graph));
    }
}

void comtrace_relationship_graph_destroy(COMTRACE_RELATIONSHIP_GRAPH *graph)
{
    if (graph == NULL) {
        return;
    }

    free(graph->nodes);
    free(graph->edges);
    free(graph->node_index_slots);
    free(graph->edge_index_slots);
    ZeroMemory(graph, sizeof(*graph));
}

static COMTRACE_GRAPH_STATUS reserve_event_capacity(
    COMTRACE_RELATIONSHIP_GRAPH *graph
)
{
    return comtrace_relationship_graph_reserve(graph, 17U, 12U, 17U);
}

static COMTRACE_GRAPH_STATUS add_event_internal(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_COM_OBJECT_IDENTITY *identity,
    const COMTRACE_ACTIVITY_IDS *activity_ids,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *process_lifecycle
)
{
    size_t current_process_index = (size_t)-1;
    size_t current_thread_index = (size_t)-1;
    size_t activity_index = (size_t)-1;
    size_t related_activity_index = (size_t)-1;
    size_t call_index;
    size_t object_index;
    size_t class_index;
    size_t iid_index;
    size_t ipid_index;
    DWORD object_process_id;
    ULONGLONG current_process_generation = 0ULL;
    ULONGLONG object_process_generation = 0ULL;
    BOOL has_current_process_generation = FALSE;
    BOOL has_object_process_generation = FALSE;
    COMTRACE_GRAPH_STATUS status;

    if (graph == NULL || identity == NULL) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }

    status = reserve_event_capacity(graph);
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }

    resolve_identity_process_generation(
        process_lifecycle,
        identity,
        identity->has_process_id ? identity->process_id : 0U,
        &current_process_generation,
        &has_current_process_generation
    );

    if (identity->has_process_id && identity->process_id != 0U) {
        status = add_process_with_generation(
            graph,
            identity->process_id,
            current_process_generation,
            has_current_process_generation,
            &current_process_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    if (identity->has_process_id && identity->process_id != 0U &&
        identity->has_thread_id && identity->thread_id != 0U) {
        status = add_thread_with_generation(
            graph,
            identity->process_id,
            identity->thread_id,
            current_process_generation,
            has_current_process_generation,
            &current_thread_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    if (activity_ids != NULL) {
        if (activity_ids->has_activity_id) {
            status = add_node(
                graph,
                COMTRACE_GRAPH_NODE_ACTIVITY,
                0U,
                0U,
                &activity_ids->activity_id,
                0ULL,
                &activity_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }

            if (current_thread_index != (size_t)-1) {
                status = add_edge(
                    graph,
                    COMTRACE_GRAPH_EDGE_THREAD_HAS_ACTIVITY,
                    current_thread_index,
                    activity_index
                );
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }
            }

            if (identity->has_call_trace_id) {
                status = add_node(
                    graph,
                    COMTRACE_GRAPH_NODE_CALL,
                    0U,
                    0U,
                    NULL,
                    identity->call_trace_id,
                    &call_index
                );
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }

                status = add_edge(
                    graph,
                    COMTRACE_GRAPH_EDGE_CALL_HAS_ACTIVITY,
                    call_index,
                    activity_index
                );
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }
            }
        }

        if (activity_ids->has_related_activity_id) {
            status = add_node(
                graph,
                COMTRACE_GRAPH_NODE_ACTIVITY,
                0U,
                0U,
                &activity_ids->related_activity_id,
                0ULL,
                &related_activity_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }

            if (activity_ids->has_activity_id &&
                memcmp(
                    &activity_ids->activity_id,
                    &activity_ids->related_activity_id,
                    sizeof(GUID)
                ) != 0) {
                status = add_edge(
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

    if (identity->has_call_trace_id) {
        status = add_call_relationship(graph, identity, process_lifecycle);
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }
    if (identity->has_call_trace_id) {
        status = add_node(
            graph,
            COMTRACE_GRAPH_NODE_CALL,
            0U,
            0U,
            NULL,
            identity->call_trace_id,
            &call_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
        if (activity_ids != NULL && activity_ids->has_activity_id) {
            COMTRACE_GRAPH_NODE *call = &graph->nodes[call_index];
            if (!call->has_guid && !call->has_ambiguous_guid) {
                call->guid = activity_ids->activity_id;
                call->has_guid = TRUE;
            } else if (call->has_guid &&
                memcmp(&call->guid, &activity_ids->activity_id, sizeof(GUID)) != 0) {
                call->has_guid = FALSE;
                call->has_ambiguous_guid = TRUE;
            }
        }
        if (identity->has_iid) {
            COMTRACE_GRAPH_NODE *call = &graph->nodes[call_index];
            if (!call->has_related_guid && !call->has_ambiguous_related_guid) {
                call->related_guid = identity->iid;
                call->has_related_guid = TRUE;
            } else if (call->has_related_guid &&
                memcmp(&call->related_guid, &identity->iid, sizeof(GUID)) != 0) {
                call->has_related_guid = FALSE;
                call->has_ambiguous_related_guid = TRUE;
            }
        }
    }

    object_index = (size_t)-1;
    class_index = (size_t)-1;
    iid_index = (size_t)-1;
    ipid_index = (size_t)-1;

    if (identity->has_clsid) {
        status = add_node(
            graph,
            COMTRACE_GRAPH_NODE_CLSID,
            0U,
            0U,
            &identity->clsid,
            0ULL,
            &class_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    if (identity->has_iid) {
        status = add_node(
            graph,
            COMTRACE_GRAPH_NODE_IID,
            0U,
            0U,
            &identity->iid,
            0ULL,
            &iid_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    if (identity->has_ipid) {
        status = add_node(
            graph,
            COMTRACE_GRAPH_NODE_IPID,
            0U,
            0U,
            &identity->ipid,
            0ULL,
            &ipid_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }

        record_identity_observation(&graph->nodes[ipid_index], identity);

        if (iid_index != (size_t)-1) {
            status = add_edge(
                graph,
                COMTRACE_GRAPH_EDGE_IPID_SUPPORTS_IID,
                ipid_index,
                iid_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
    }

    object_process_id = identity->has_target_process_id && identity->target_process_id != 0U
        ? identity->target_process_id
        : (identity->has_process_id && identity->process_id != 0U
            ? identity->process_id
            : 0U);

    resolve_identity_process_generation(
        process_lifecycle,
        identity,
        object_process_id,
        &object_process_generation,
        &has_object_process_generation
    );

    if (identity->has_oid && object_process_id != 0U) {
        size_t owner_process_index;

        status = add_process_with_generation(
            graph,
            object_process_id,
            object_process_generation,
            has_object_process_generation,
            &owner_process_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }

        status = add_node_with_generation(
            graph,
            COMTRACE_GRAPH_NODE_COM_OBJECT,
            object_process_id,
            0U,
            NULL,
            identity->oid,
            object_process_generation,
            has_object_process_generation,
            &object_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }

        record_identity_observation(&graph->nodes[object_index], identity);
        if (identity->has_iid && is_data_object_iid(&identity->iid)) {
            graph->nodes[object_index].has_data_object_iid = TRUE;
        }

        status = add_edge(
            graph,
            COMTRACE_GRAPH_EDGE_PROCESS_OWNS_OBJECT,
            owner_process_index,
            object_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }

        if (identity->has_call_trace_id) {
            status = add_node(
                graph,
                COMTRACE_GRAPH_NODE_CALL,
                0U,
                0U,
                NULL,
                identity->call_trace_id,
                &call_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }

            status = add_edge(
                graph,
                COMTRACE_GRAPH_EDGE_CALL_USES_OBJECT,
                call_index,
                object_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }

        if (class_index != (size_t)-1) {
            status = add_edge(
                graph,
                COMTRACE_GRAPH_EDGE_OBJECT_HAS_CLSID,
                object_index,
                class_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
        if (iid_index != (size_t)-1) {
            status = add_edge(
                graph,
                COMTRACE_GRAPH_EDGE_OBJECT_EXPOSES_IID,
                object_index,
                iid_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }

        if (ipid_index != (size_t)-1) {
            status = add_edge(
                graph,
                COMTRACE_GRAPH_EDGE_OBJECT_HAS_IPID,
                object_index,
                ipid_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
    }

    return COMTRACE_GRAPH_SUCCESS;
}


COMTRACE_GRAPH_STATUS comtrace_relationship_graph_add_event_with_lifecycle(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_COM_OBJECT_IDENTITY *identity,
    const COMTRACE_ACTIVITY_IDS *activity_ids,
    const COMTRACE_PROCESS_LIFECYCLE_CATALOG *process_lifecycle
)
{
    return add_event_internal(
        graph,
        identity,
        activity_ids,
        process_lifecycle
    );
}

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_add_event(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_COM_OBJECT_IDENTITY *identity,
    const COMTRACE_ACTIVITY_IDS *activity_ids
)
{
    return add_event_internal(graph, identity, activity_ids, NULL);
}


static int add_graph_reservation_count(size_t *count, size_t amount)
{
    if (amount > (size_t)-1 - *count) {
        return 0;
    }
    *count += amount;
    return 1;
}

static COMTRACE_GRAPH_STATUS reserve_lifetime_record_capacity(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_LIFETIME_RECORD *record
)
{
    size_t additional_nodes = 2U;
    size_t additional_edges = 1U;
    size_t position;

    if (record->has_class_id &&
        (!add_graph_reservation_count(&additional_nodes, 1U) ||
         !add_graph_reservation_count(&additional_edges, 1U))) {
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }
    if (record->interface_id_count != 0U) {
        if (!add_graph_reservation_count(&additional_nodes, record->interface_id_count) ||
            !add_graph_reservation_count(&additional_edges, record->interface_id_count)) {
            return COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
    } else if (record->has_interface_id &&
        (!add_graph_reservation_count(&additional_nodes, 1U) ||
         !add_graph_reservation_count(&additional_edges, 1U))) {
        return COMTRACE_GRAPH_ALLOCATION_FAILED;
    }
    for (position = 0U; position < record->activity_id_count; ++position) {
        const COMTRACE_LIFETIME_ACTIVITY_ID *activity = &record->activity_ids[position];
        if (activity->has_activity_id &&
            (!add_graph_reservation_count(&additional_nodes, 1U) ||
             !add_graph_reservation_count(&additional_edges, 1U))) {
            return COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
        if (activity->has_related_activity_id) {
            if (!add_graph_reservation_count(&additional_nodes, 1U)) {
                return COMTRACE_GRAPH_ALLOCATION_FAILED;
            }
            if (activity->has_activity_id &&
                memcmp(&activity->activity_id, &activity->related_activity_id, sizeof(GUID)) != 0 &&
                !add_graph_reservation_count(&additional_edges, 1U)) {
                return COMTRACE_GRAPH_ALLOCATION_FAILED;
            }
        }
    }
    for (position = 0U; position < record->native_identity_count; ++position) {
        const COMTRACE_LIFETIME_NATIVE_IDENTITY *identity = &record->native_identities[position];
        if (!add_graph_reservation_count(&additional_nodes, 1U) ||
            !add_graph_reservation_count(&additional_edges, 1U)) {
            return COMTRACE_GRAPH_ALLOCATION_FAILED;
        }
        if (identity->has_native_ipid) {
            if (!add_graph_reservation_count(&additional_nodes, 1U) ||
                !add_graph_reservation_count(&additional_edges, 1U)) {
                return COMTRACE_GRAPH_ALLOCATION_FAILED;
            }
            if (identity->has_interface_id &&
                (!add_graph_reservation_count(&additional_nodes, 1U) ||
                 !add_graph_reservation_count(&additional_edges, 1U))) {
                return COMTRACE_GRAPH_ALLOCATION_FAILED;
            }
        }
    }
    return comtrace_relationship_graph_reserve(
        graph, additional_nodes, additional_edges, additional_nodes);
}

COMTRACE_GRAPH_STATUS comtrace_relationship_graph_add_lifetime_record(
    COMTRACE_RELATIONSHIP_GRAPH *graph,
    const COMTRACE_LIFETIME_RECORD *record
)
{
    size_t process_index;
    size_t object_index;
    size_t class_index = (size_t)-1;
    size_t interface_index = (size_t)-1;
    size_t activity_index = (size_t)-1;
    size_t related_activity_index = (size_t)-1;
    COMTRACE_GRAPH_STATUS status;

    if (graph == NULL ||
        record == NULL ||
        record->process_id == 0U ||
        record->object_instance_id == 0ULL ||
        (record->interface_id_count != 0U && record->interface_ids == NULL) ||
        (record->native_identity_count != 0U && record->native_identities == NULL) ||
        (record->activity_id_count != 0U && record->activity_ids == NULL)) {
        return COMTRACE_GRAPH_INVALID_ARGUMENT;
    }

    status = reserve_lifetime_record_capacity(graph, record);
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }

    status = add_process_with_generation(
        graph,
        record->process_id,
        record->process_generation,
        record->has_process_generation,
        &process_index
    );
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }

    status = add_node_with_generation(
        graph,
        COMTRACE_GRAPH_NODE_COM_LIFETIME_OBJECT,
        record->process_id,
        0U,
        record->has_instrumentation_id ? &record->instrumentation_id : NULL,
        record->object_instance_id,
        record->process_generation,
        record->has_process_generation,
        &object_index
    );
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }

    graph->nodes[object_index].observation_count = record->observation_count;
    graph->nodes[object_index].first_seen_timestamp =
        (LONGLONG)record->first_seen_timestamp;
    graph->nodes[object_index].last_seen_timestamp =
        (LONGLONG)record->last_seen_timestamp;
    graph->nodes[object_index].has_observed_timestamp =
        record->observation_count != 0ULL;
    if (record->interface_id_count != 0U) {
        size_t iid_position;
        for (iid_position = 0U; iid_position < record->interface_id_count; ++iid_position) {
            if (is_data_object_iid(&record->interface_ids[iid_position].interface_id)) {
                graph->nodes[object_index].has_data_object_iid = TRUE;
                break;
            }
        }
    } else if (record->has_interface_id &&
        is_data_object_iid(&record->interface_id)) {
        graph->nodes[object_index].has_data_object_iid = TRUE;
    }

    status = add_edge(
        graph,
        COMTRACE_GRAPH_EDGE_PROCESS_OWNS_LIFETIME_OBJECT,
        process_index,
        object_index
    );
    if (status != COMTRACE_GRAPH_SUCCESS) {
        return status;
    }

    if (record->has_class_id) {
        status = add_node(
            graph,
            COMTRACE_GRAPH_NODE_CLSID,
            0U,
            0U,
            &record->class_id,
            0ULL,
            &class_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }

        status = add_edge(
            graph,
            COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_HAS_CLSID,
            object_index,
            class_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    if (record->interface_id_count != 0U) {
        size_t position;

        for (position = 0U; position < record->interface_id_count; ++position) {
            status = add_node(
                graph,
                COMTRACE_GRAPH_NODE_IID,
                0U,
                0U,
                &record->interface_ids[position].interface_id,
                0ULL,
                &interface_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }

            status = add_edge(
                graph,
                COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_EXPOSES_IID,
                object_index,
                interface_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }
        }
    } else if (record->has_interface_id) {
        status = add_node(
            graph,
            COMTRACE_GRAPH_NODE_IID,
            0U,
            0U,
            &record->interface_id,
            0ULL,
            &interface_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }

        status = add_edge(
            graph,
            COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_EXPOSES_IID,
            object_index,
            interface_index
        );
        if (status != COMTRACE_GRAPH_SUCCESS) {
            return status;
        }
    }

    {
        size_t position;

        for (position = 0U; position < record->activity_id_count; ++position) {
            const COMTRACE_LIFETIME_ACTIVITY_ID *activity =
                &record->activity_ids[position];

            activity_index = (size_t)-1;
            related_activity_index = (size_t)-1;

            if (activity->has_activity_id) {
                status = add_node(
                    graph,
                    COMTRACE_GRAPH_NODE_ACTIVITY,
                    0U,
                    0U,
                    &activity->activity_id,
                    0ULL,
                    &activity_index
                );
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }

                status = add_edge(
                    graph,
                    COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_HAS_ACTIVITY,
                    object_index,
                    activity_index
                );
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }
            }

            if (activity->has_related_activity_id) {
                status = add_node(
                    graph,
                    COMTRACE_GRAPH_NODE_ACTIVITY,
                    0U,
                    0U,
                    &activity->related_activity_id,
                    0ULL,
                    &related_activity_index
                );
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }

                if (activity->has_activity_id &&
                    memcmp(
                        &activity->activity_id,
                        &activity->related_activity_id,
                        sizeof(GUID)
                    ) != 0) {
                    status = add_edge(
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
    }

    {
        size_t position;

        for (position = 0U; position < record->native_identity_count; ++position) {
            const COMTRACE_LIFETIME_NATIVE_IDENTITY *native_identity =
                &record->native_identities[position];
            size_t native_object_index;
            size_t ipid_index;
            size_t native_iid_index;

            status = add_node_with_generation(
                graph,
                COMTRACE_GRAPH_NODE_COM_OBJECT,
                record->process_id,
                0U,
                NULL,
                native_identity->native_object_id,
                record->process_generation,
                record->has_process_generation,
                &native_object_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }

            status = add_edge(
                graph,
                COMTRACE_GRAPH_EDGE_LIFETIME_OBJECT_MAPS_TO_NATIVE_OBJECT,
                object_index,
                native_object_index
            );
            if (status != COMTRACE_GRAPH_SUCCESS) {
                return status;
            }

            if (native_identity->has_native_ipid) {
                status = add_node(
                    graph,
                    COMTRACE_GRAPH_NODE_IPID,
                    0U,
                    0U,
                    &native_identity->native_ipid,
                    0ULL,
                    &ipid_index
                );
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }

                status = add_edge(
                    graph,
                    COMTRACE_GRAPH_EDGE_OBJECT_HAS_IPID,
                    native_object_index,
                    ipid_index
                );
                if (status != COMTRACE_GRAPH_SUCCESS) {
                    return status;
                }

                if (native_identity->has_interface_id) {
                    status = add_node(
                        graph,
                        COMTRACE_GRAPH_NODE_IID,
                        0U,
                        0U,
                        &native_identity->interface_id,
                        0ULL,
                        &native_iid_index
                    );
                    if (status != COMTRACE_GRAPH_SUCCESS) {
                        return status;
                    }

                    status = add_edge(
                        graph,
                        COMTRACE_GRAPH_EDGE_IPID_SUPPORTS_IID,
                        ipid_index,
                        native_iid_index
                    );
                    if (status != COMTRACE_GRAPH_SUCCESS) {
                        return status;
                    }
                }
            }
        }
    }

    return COMTRACE_GRAPH_SUCCESS;
}

size_t comtrace_relationship_graph_node_count(
    const COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_NODE_TYPE type
)
{
    size_t count = 0U;
    size_t index;

    if (graph == NULL) {
        return 0U;
    }

    for (index = 0U; index < graph->node_count; ++index) {
        if (graph->nodes[index].type == type) {
            ++count;
        }
    }

    return count;
}

size_t comtrace_relationship_graph_edge_count(
    const COMTRACE_RELATIONSHIP_GRAPH *graph,
    COMTRACE_GRAPH_EDGE_TYPE type
)
{
    size_t count = 0U;
    size_t index;

    if (graph == NULL) {
        return 0U;
    }

    for (index = 0U; index < graph->edge_count; ++index) {
        if (graph->edges[index].type == type) {
            ++count;
        }
    }

    return count;
}

const COMTRACE_GRAPH_NODE *comtrace_relationship_graph_get_node(
    const COMTRACE_RELATIONSHIP_GRAPH *graph,
    size_t index
)
{
    if (graph == NULL || index >= graph->node_count) {
        return NULL;
    }

    return &graph->nodes[index];
}

const COMTRACE_GRAPH_EDGE *comtrace_relationship_graph_get_edge(
    const COMTRACE_RELATIONSHIP_GRAPH *graph,
    size_t index
)
{
    if (graph == NULL || index >= graph->edge_count) {
        return NULL;
    }

    return &graph->edges[index];
}
