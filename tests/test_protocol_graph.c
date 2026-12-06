#include "relationship_graph_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int test_rpc_pair(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_RPC_TIMELINE timeline;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&timeline, sizeof(timeline));
    timeline.records = (COMTRACE_RPC_TIMELINE_RECORD *)calloc(2U, sizeof(*timeline.records));
    if (timeline.records == NULL) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    timeline.record_count = 2U;
    timeline.records[0].process_id = 100U;
    timeline.records[0].thread_id = 101U;
    timeline.records[0].has_start = TRUE;
    timeline.records[0].has_stop = TRUE;
    timeline.records[0].stop_process_id = 102U;
    timeline.records[0].stop_thread_id = 103U;
    timeline.records[0].has_correlated_record = TRUE;
    timeline.records[0].correlated_record_index = 1U;
    timeline.records[0].has_activity_id = TRUE;
    timeline.records[0].activity_id.Data1 = 10U;
    timeline.records[1].process_id = 200U;
    timeline.records[1].thread_id = 201U;
    timeline.records[1].has_start = TRUE;
    timeline.records[1].has_correlated_record = TRUE;
    timeline.records[1].correlated_record_index = 0U;
    timeline.records[1].has_activity_id = TRUE;
    timeline.records[1].activity_id.Data1 = 10U;

    if (comtrace_relationship_graph_add_rpc_timeline(&graph, &timeline, NULL) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_node_count(&graph, COMTRACE_GRAPH_NODE_RPC_CALL) != 2U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_RPC_CALL) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_RPC_CALL_HAS_ACTIVITY) != 2U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_PROCESS_COMPLETES_RPC_CALL) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_THREAD_COMPLETES_RPC_CALL) != 1U) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    free(timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_dde_exchange(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_DDE_TIMELINE timeline;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&timeline, sizeof(timeline));
    timeline.records = (COMTRACE_DDE_TIMELINE_RECORD *)calloc(2U, sizeof(*timeline.records));
    timeline.exchanges = (COMTRACE_DDE_EXCHANGE *)calloc(1U, sizeof(*timeline.exchanges));
    if (timeline.records == NULL || timeline.exchanges == NULL) {
        free(timeline.records);
        free(timeline.exchanges);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    timeline.record_count = 2U;
    timeline.exchange_count = 1U;
    timeline.records[0].process_id = 300U;
    timeline.records[0].thread_id = 301U;
    timeline.records[0].conversation_id = 40U;
    timeline.records[0].conversation_correlation_id = 70U;
    timeline.records[0].transaction_instance_id = 60U;
    timeline.records[0].transaction_correlation_id = 70U;
    timeline.records[1].process_id = 400U;
    timeline.records[1].thread_id = 401U;
    timeline.records[1].conversation_id = 41U;
    timeline.records[1].conversation_correlation_id = 70U;
    timeline.records[1].has_callback = TRUE;
    timeline.records[1].callback_timestamp = 150U;
    timeline.records[1].transaction_correlation_id = 70U;
    timeline.exchanges[0].client_record_index = 0U;
    timeline.exchanges[0].server_record_index = 1U;

    if (comtrace_relationship_graph_add_dde_timeline(&graph, &timeline, NULL) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_node_count(&graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION) != 2U ||
        comtrace_relationship_graph_node_count(&graph, COMTRACE_GRAPH_NODE_DDE_TRANSACTION) != 1U ||
        comtrace_relationship_graph_node_count(&graph, COMTRACE_GRAPH_NODE_DDE_CALLBACK) != 1U ||
        comtrace_relationship_graph_node_count(&graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION_CORRELATION) != 1U ||
        comtrace_relationship_graph_node_count(&graph, COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_DDE_CALLBACK_HAS_CORRELATION) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_DDE_CALLBACK) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_THREAD_RECEIVES_DDE_CALLBACK) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_DDE_TRANSACTION_EXCHANGES_WITH) != 1U) {
        free(timeline.records);
        free(timeline.exchanges);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    free(timeline.records);
    free(timeline.exchanges);
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_ole_operation(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_OLE_TIMELINE timeline;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&timeline, sizeof(timeline));
    timeline.records = (COMTRACE_OLE_TIMELINE_RECORD *)calloc(1U, sizeof(*timeline.records));
    if (timeline.records == NULL) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    timeline.record_count = 1U;
    timeline.records[0].process_id = 500U;
    timeline.records[0].thread_id = 501U;
    memcpy(timeline.records[0].operation, L"OLE_DragDrop_DoDragDrop", sizeof(L"OLE_DragDrop_DoDragDrop"));
    timeline.records[0].has_start = TRUE;
    timeline.records[0].start_timestamp = 10ULL;
    timeline.records[0].has_stop = TRUE;
    timeline.records[0].stop_process_id = 502U;
    timeline.records[0].stop_thread_id = 503U;
    timeline.records[0].stop_timestamp = 20ULL;
    timeline.records[0].has_activity_id = TRUE;
    timeline.records[0].activity_id.Data1 = 80U;
    if (comtrace_relationship_graph_add_ole_timeline(&graph, &timeline, NULL) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_node_count(&graph, COMTRACE_GRAPH_NODE_OLE_OPERATION) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_OLE_OPERATION_HAS_ACTIVITY) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_THREAD_INITIATES_OLE_OPERATION) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_PROCESS_OBSERVES_OLE_OPERATION) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_THREAD_COMPLETES_OLE_OPERATION) != 1U ||
        !graph.nodes[0].has_observed_timestamp ||
        graph.nodes[0].first_seen_timestamp != 10LL ||
        graph.nodes[0].last_seen_timestamp != 20LL ||
        wcscmp(graph.nodes[0].label, L"OLE_DragDrop_DoDragDrop") != 0) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    free(timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_ole_operation_without_terminator(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_OLE_TIMELINE timeline;
    size_t index;
    int found = 0;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&timeline, sizeof(timeline));
    timeline.records = (COMTRACE_OLE_TIMELINE_RECORD *)calloc(
        1U,
        sizeof(*timeline.records)
    );
    if (timeline.records == NULL) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    timeline.record_count = 1U;
    timeline.records[0].process_id = 505U;
    timeline.records[0].has_start = TRUE;
    for (index = 0U; index < _countof(timeline.records[0].operation); ++index) {
        timeline.records[0].operation[index] = L'X';
    }

    if (comtrace_relationship_graph_add_ole_timeline(&graph, &timeline, NULL) !=
        COMTRACE_GRAPH_SUCCESS) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    for (index = 0U; index < graph.node_count; ++index) {
        const COMTRACE_GRAPH_NODE *node = &graph.nodes[index];
        if (node->type == COMTRACE_GRAPH_NODE_OLE_OPERATION) {
            size_t expected_length = _countof(timeline.records[0].operation);
            size_t label_capacity = _countof(node->label);
            if (expected_length >= label_capacity) {
                expected_length = label_capacity - 1U;
            }
            if (wcslen(node->label) != expected_length ||
                node->label[expected_length] != L'\0' ||
                node->label[0] != L'X') {
                free(timeline.records);
                comtrace_relationship_graph_destroy(&graph);
                return 0;
            }
            found = 1;
            break;
        }
    }

    free(timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return found;
}

static int test_ole_related_activity(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_OLE_TIMELINE timeline;
    size_t index;
    size_t operation_count = 0U;
    int found_related_only = 0;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&timeline, sizeof(timeline));
    timeline.records = (COMTRACE_OLE_TIMELINE_RECORD *)calloc(
        2U,
        sizeof(*timeline.records)
    );
    if (timeline.records == NULL) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    timeline.record_count = 2U;
    timeline.records[0].process_id = 510U;
    timeline.records[0].thread_id = 511U;
    timeline.records[0].has_start = TRUE;
    timeline.records[0].has_activity_id = TRUE;
    timeline.records[0].activity_id.Data1 = 81U;
    timeline.records[0].has_related_activity_id = TRUE;
    timeline.records[0].related_activity_id.Data1 = 82U;
    memcpy(
        timeline.records[0].operation,
        L"OLE_DragDrop_DoDragDrop",
        sizeof(L"OLE_DragDrop_DoDragDrop")
    );

    timeline.records[1].process_id = 520U;
    timeline.records[1].has_start = TRUE;
    timeline.records[1].has_related_activity_id = TRUE;
    timeline.records[1].related_activity_id.Data1 = 82U;
    memcpy(
        timeline.records[1].operation,
        L"OLE_Clipboard_GetClipboard",
        sizeof(L"OLE_Clipboard_GetClipboard")
    );

    if (comtrace_relationship_graph_add_ole_timeline(
            &graph,
            &timeline,
            NULL
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_node_count(
            &graph,
            COMTRACE_GRAPH_NODE_ACTIVITY
        ) != 2U ||
        comtrace_relationship_graph_edge_count(
            &graph,
            COMTRACE_GRAPH_EDGE_OLE_OPERATION_HAS_ACTIVITY
        ) != 1U ||
        comtrace_relationship_graph_edge_count(
            &graph,
            COMTRACE_GRAPH_EDGE_ACTIVITY_RELATED_TO
        ) != 1U) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    for (index = 0U; index < graph.node_count; ++index) {
        const COMTRACE_GRAPH_NODE *node = &graph.nodes[index];

        if (node->type == COMTRACE_GRAPH_NODE_OLE_OPERATION) {
            ++operation_count;
            if (wcscmp(node->label, L"OLE_Clipboard_GetClipboard") == 0 &&
                !node->has_guid) {
                found_related_only = 1;
            }
        }
    }

    free(timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return operation_count == 2U && found_related_only;
}

static int test_ole_data_object_link(void)
{
    static const GUID data_object_iid = {
        0x0000010E, 0x0000, 0x0000,
        {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}
    };
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_COM_OBJECT_IDENTITY identity;
    COMTRACE_ACTIVITY_IDS activity_ids;
    COMTRACE_OLE_TIMELINE timeline;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&identity, sizeof(identity));
    ZeroMemory(&activity_ids, sizeof(activity_ids));
    ZeroMemory(&timeline, sizeof(timeline));
    identity.process_id = 500U;
    identity.thread_id = 501U;
    identity.oid = 0x1234ULL;
    identity.has_process_id = TRUE;
    identity.has_thread_id = TRUE;
    identity.has_oid = TRUE;
    identity.iid = data_object_iid;
    identity.has_iid = TRUE;
    identity.call_trace_id = 99ULL;
    identity.has_call_trace_id = TRUE;
    activity_ids.has_activity_id = TRUE;
    activity_ids.activity_id.Data1 = 80U;
    timeline.records = (COMTRACE_OLE_TIMELINE_RECORD *)calloc(1U, sizeof(*timeline.records));
    if (timeline.records == NULL) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    timeline.record_count = 1U;
    timeline.records[0].process_id = 510U;
    timeline.records[0].thread_id = 511U;
    timeline.records[0].has_start = TRUE;
    timeline.records[0].has_activity_id = TRUE;
    timeline.records[0].activity_id = activity_ids.activity_id;

    if (comtrace_relationship_graph_add_event(&graph, &identity, &activity_ids) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_ole_timeline(&graph, &timeline, NULL) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_link_ole_data_objects(&graph) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_OLE_OPERATION_USES_DATA_OBJECT) != 1U) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    free(timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_ole_data_object_link_rejects_ambiguity(void)
{
    static const GUID data_object_iid = {
        0x0000010E, 0x0000, 0x0000,
        {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}
    };
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_COM_OBJECT_IDENTITY identity;
    COMTRACE_ACTIVITY_IDS activity_ids;
    COMTRACE_OLE_TIMELINE timeline;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&identity, sizeof(identity));
    ZeroMemory(&activity_ids, sizeof(activity_ids));
    ZeroMemory(&timeline, sizeof(timeline));
    identity.process_id = 500U;
    identity.thread_id = 501U;
    identity.oid = 0x1234ULL;
    identity.has_process_id = TRUE;
    identity.has_thread_id = TRUE;
    identity.has_oid = TRUE;
    identity.iid = data_object_iid;
    identity.has_iid = TRUE;
    identity.call_trace_id = 99ULL;
    identity.has_call_trace_id = TRUE;
    activity_ids.has_activity_id = TRUE;
    activity_ids.activity_id.Data1 = 80U;

    timeline.records = (COMTRACE_OLE_TIMELINE_RECORD *)calloc(
        1U, sizeof(*timeline.records));
    if (timeline.records == NULL) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    timeline.record_count = 1U;
    timeline.records[0].process_id = 510U;
    timeline.records[0].thread_id = 511U;
    timeline.records[0].has_start = TRUE;
    timeline.records[0].has_activity_id = TRUE;
    timeline.records[0].activity_id = activity_ids.activity_id;

    if (comtrace_relationship_graph_add_event(&graph, &identity, &activity_ids) !=
        COMTRACE_GRAPH_SUCCESS) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    identity.oid = 0x5678ULL;
    identity.call_trace_id = 100ULL;
    if (comtrace_relationship_graph_add_event(&graph, &identity, &activity_ids) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_ole_timeline(&graph, &timeline, NULL) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_link_ole_data_objects(&graph) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_node_count(&graph, COMTRACE_GRAPH_NODE_COM_OBJECT) != 2U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_OLE_OPERATION_USES_DATA_OBJECT) != 0U) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    free(timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_rpc_com_call_link(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_COM_OBJECT_IDENTITY identity;
    COMTRACE_ACTIVITY_IDS activity_ids;
    COMTRACE_RPC_TIMELINE timeline;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&identity, sizeof(identity));
    ZeroMemory(&activity_ids, sizeof(activity_ids));
    ZeroMemory(&timeline, sizeof(timeline));
    identity.process_id = 600U;
    identity.thread_id = 601U;
    identity.oid = 0x2222ULL;
    identity.has_process_id = TRUE;
    identity.has_thread_id = TRUE;
    identity.has_oid = TRUE;
    identity.iid.Data1 = 0x12345678U;
    identity.has_iid = TRUE;
    identity.call_trace_id = 101ULL;
    identity.has_call_trace_id = TRUE;
    activity_ids.has_activity_id = TRUE;
    activity_ids.activity_id.Data1 = 90U;
    timeline.records = (COMTRACE_RPC_TIMELINE_RECORD *)calloc(1U, sizeof(*timeline.records));
    if (timeline.records == NULL) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    timeline.record_count = 1U;
    timeline.records[0].process_id = 600U;
    timeline.records[0].thread_id = 601U;
    timeline.records[0].has_start = TRUE;
    timeline.records[0].has_activity_id = TRUE;
    timeline.records[0].activity_id = activity_ids.activity_id;
    timeline.records[0].has_interface_uuid = TRUE;
    timeline.records[0].interface_uuid = identity.iid;

    if (comtrace_relationship_graph_add_event(&graph, &identity, &activity_ids) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_rpc_timeline(&graph, &timeline, NULL) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_link_rpc_com_calls(&graph) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_COM_CALL) != 1U) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    free(timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_rpc_interface_uuid_does_not_override_activity_mismatch(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_COM_OBJECT_IDENTITY identity;
    COMTRACE_ACTIVITY_IDS activity_ids;
    COMTRACE_RPC_TIMELINE timeline;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&identity, sizeof(identity));
    ZeroMemory(&activity_ids, sizeof(activity_ids));
    ZeroMemory(&timeline, sizeof(timeline));

    identity.process_id = 650U;
    identity.thread_id = 651U;
    identity.has_process_id = TRUE;
    identity.has_thread_id = TRUE;
    identity.iid.Data1 = 0x12345678U;
    identity.has_iid = TRUE;
    identity.call_trace_id = 65001ULL;
    identity.has_call_trace_id = TRUE;
    activity_ids.has_activity_id = TRUE;
    activity_ids.activity_id.Data1 = 901U;

    timeline.records = (COMTRACE_RPC_TIMELINE_RECORD *)calloc(1U, sizeof(*timeline.records));
    if (timeline.records == NULL) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    timeline.record_count = 1U;
    timeline.records[0].process_id = identity.process_id;
    timeline.records[0].thread_id = identity.thread_id;
    timeline.records[0].has_start = TRUE;
    timeline.records[0].has_activity_id = TRUE;
    timeline.records[0].activity_id.Data1 = 902U;
    timeline.records[0].has_interface_uuid = TRUE;
    timeline.records[0].interface_uuid = identity.iid;

    if (comtrace_relationship_graph_add_event(&graph, &identity, &activity_ids) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_rpc_timeline(&graph, &timeline, NULL) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_link_rpc_com_calls(&graph) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_edge_count(
            &graph, COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_COM_CALL) != 0U) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    free(timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_ambiguous_cross_layer_links_are_not_created(void)
{
    static const GUID data_object_iid = {
        0x0000010E, 0x0000, 0x0000,
        {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}
    };
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_COM_OBJECT_IDENTITY identity;
    COMTRACE_ACTIVITY_IDS activity_ids;
    COMTRACE_OLE_TIMELINE ole_timeline;
    COMTRACE_RPC_TIMELINE rpc_timeline;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&identity, sizeof(identity));
    ZeroMemory(&activity_ids, sizeof(activity_ids));
    ZeroMemory(&ole_timeline, sizeof(ole_timeline));
    ZeroMemory(&rpc_timeline, sizeof(rpc_timeline));
    activity_ids.has_activity_id = TRUE;
    activity_ids.activity_id.Data1 = 120U;
    identity.process_id = 700U;
    identity.thread_id = 701U;
    identity.has_process_id = TRUE;
    identity.has_thread_id = TRUE;
    identity.has_oid = TRUE;
    identity.has_iid = TRUE;
    identity.iid = data_object_iid;
    identity.has_call_trace_id = TRUE;
    identity.oid = 0x3001ULL;
    identity.call_trace_id = 301ULL;

    ole_timeline.records = (COMTRACE_OLE_TIMELINE_RECORD *)calloc(1U, sizeof(*ole_timeline.records));
    rpc_timeline.records = (COMTRACE_RPC_TIMELINE_RECORD *)calloc(1U, sizeof(*rpc_timeline.records));
    if (ole_timeline.records == NULL || rpc_timeline.records == NULL) {
        free(ole_timeline.records);
        free(rpc_timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    ole_timeline.record_count = 1U;
    ole_timeline.records[0].process_id = 700U;
    ole_timeline.records[0].has_start = TRUE;
    ole_timeline.records[0].has_activity_id = TRUE;
    ole_timeline.records[0].activity_id = activity_ids.activity_id;
    rpc_timeline.record_count = 1U;
    rpc_timeline.records[0].process_id = 700U;
    rpc_timeline.records[0].has_start = TRUE;
    rpc_timeline.records[0].has_activity_id = TRUE;
    rpc_timeline.records[0].activity_id = activity_ids.activity_id;
    rpc_timeline.records[0].has_interface_uuid = TRUE;
    rpc_timeline.records[0].interface_uuid = data_object_iid;

    if (comtrace_relationship_graph_add_event(&graph, &identity, &activity_ids) !=
            COMTRACE_GRAPH_SUCCESS) {
        free(ole_timeline.records);
        free(rpc_timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    identity.oid = 0x3002ULL;
    identity.call_trace_id = 302ULL;
    if (comtrace_relationship_graph_add_event(&graph, &identity, &activity_ids) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_ole_timeline(&graph, &ole_timeline, NULL) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_rpc_timeline(&graph, &rpc_timeline, NULL) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_link_ole_data_objects(&graph) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_link_rpc_com_calls(&graph) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_OLE_OPERATION_USES_DATA_OBJECT) != 0U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_COM_CALL) != 0U) {
        free(ole_timeline.records);
        free(rpc_timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    free(ole_timeline.records);
    free(rpc_timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_rpc_request_response_chain(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_COM_OBJECT_IDENTITY identities[2];
    COMTRACE_ACTIVITY_IDS activities[2];
    COMTRACE_RPC_TIMELINE timeline;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(identities, sizeof(identities));
    ZeroMemory(activities, sizeof(activities));
    ZeroMemory(&timeline, sizeof(timeline));
    timeline.records = (COMTRACE_RPC_TIMELINE_RECORD *)calloc(2U, sizeof(*timeline.records));
    if (timeline.records == NULL) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    activities[0].has_activity_id = TRUE;
    activities[0].activity_id.Data1 = 130U;
    activities[0].has_related_activity_id = TRUE;
    activities[0].related_activity_id.Data1 = 131U;
    activities[1].has_activity_id = TRUE;
    activities[1].activity_id.Data1 = 131U;
    activities[1].has_related_activity_id = TRUE;
    activities[1].related_activity_id.Data1 = 130U;

    identities[0].process_id = 610U;
    identities[0].thread_id = 611U;
    identities[0].oid = 0x4101ULL;
    identities[0].has_process_id = TRUE;
    identities[0].has_thread_id = TRUE;
    identities[0].has_oid = TRUE;
    identities[0].iid.Data1 = 0x12345678U;
    identities[0].has_iid = TRUE;
    identities[0].call_trace_id = 4101ULL;
    identities[0].has_call_trace_id = TRUE;
    identities[1] = identities[0];
    identities[1].process_id = 620U;
    identities[1].thread_id = 621U;
    identities[1].oid = 0x4201ULL;
    identities[1].call_trace_id = 4201ULL;

    if (comtrace_relationship_graph_add_event(&graph, &identities[0], &activities[0]) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_event(&graph, &identities[1], &activities[1]) !=
            COMTRACE_GRAPH_SUCCESS) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    timeline.record_count = 2U;
    timeline.records[0].process_id = 610U;
    timeline.records[0].thread_id = 611U;
    timeline.records[0].has_start = TRUE;
    timeline.records[0].role = COMTRACE_RPC_ROLE_CLIENT;
    timeline.records[0].has_activity_id = TRUE;
    timeline.records[0].activity_id = activities[0].activity_id;
    timeline.records[0].has_related_activity_id = TRUE;
    timeline.records[0].related_activity_id = activities[0].related_activity_id;
    timeline.records[0].has_interface_uuid = TRUE;
    timeline.records[0].interface_uuid = identities[0].iid;
    timeline.records[0].has_correlated_record = TRUE;
    timeline.records[0].correlated_record_index = 1U;

    timeline.records[1].process_id = 620U;
    timeline.records[1].thread_id = 621U;
    timeline.records[1].has_start = TRUE;
    timeline.records[1].role = COMTRACE_RPC_ROLE_SERVER;
    timeline.records[1].has_activity_id = TRUE;
    timeline.records[1].activity_id = activities[1].activity_id;
    timeline.records[1].has_related_activity_id = TRUE;
    timeline.records[1].related_activity_id = activities[1].related_activity_id;
    timeline.records[1].has_interface_uuid = TRUE;
    timeline.records[1].interface_uuid = identities[1].iid;
    timeline.records[1].has_correlated_record = TRUE;
    timeline.records[1].correlated_record_index = 0U;

    if (comtrace_relationship_graph_add_rpc_timeline(&graph, &timeline, NULL) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_link_rpc_com_calls(&graph) !=
            COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_RPC_CALL) != 1U ||
        comtrace_relationship_graph_edge_count(&graph, COMTRACE_GRAPH_EDGE_RPC_CALL_CORRELATES_WITH_COM_CALL) != 2U) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    free(timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_protocol_and_com_nodes_share_indexes(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_RPC_TIMELINE timeline;
    COMTRACE_COM_OBJECT_IDENTITY identity;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&timeline, sizeof(timeline));
    ZeroMemory(&identity, sizeof(identity));

    timeline.records = (COMTRACE_RPC_TIMELINE_RECORD *)calloc(
        1U,
        sizeof(*timeline.records)
    );
    if (timeline.records == NULL) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    timeline.record_count = 1U;
    timeline.records[0].process_id = 100U;
    timeline.records[0].thread_id = 101U;
    timeline.records[0].has_start = TRUE;

    identity.process_id = 100U;
    identity.thread_id = 101U;
    identity.has_process_id = TRUE;
    identity.has_thread_id = TRUE;

    if (comtrace_relationship_graph_add_rpc_timeline(
            &graph,
            &timeline,
            NULL
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_event(
            &graph,
            &identity,
            NULL
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_node_count(
            &graph,
            COMTRACE_GRAPH_NODE_PROCESS
        ) != 1U ||
        comtrace_relationship_graph_node_count(
            &graph,
            COMTRACE_GRAPH_NODE_THREAD
        ) != 1U ||
        comtrace_relationship_graph_edge_count(
            &graph,
            COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD
        ) != 1U) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    comtrace_relationship_graph_destroy(&graph);
    comtrace_relationship_graph_init(&graph);

    timeline.records[0].process_id = 200U;
    timeline.records[0].thread_id = 201U;
    identity.process_id = 200U;
    identity.thread_id = 201U;

    if (comtrace_relationship_graph_add_event(
            &graph,
            &identity,
            NULL
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_rpc_timeline(
            &graph,
            &timeline,
            NULL
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_node_count(
            &graph,
            COMTRACE_GRAPH_NODE_PROCESS
        ) != 1U ||
        comtrace_relationship_graph_node_count(
            &graph,
            COMTRACE_GRAPH_NODE_THREAD
        ) != 1U ||
        comtrace_relationship_graph_edge_count(
            &graph,
            COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD
        ) != 1U) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    comtrace_relationship_graph_destroy(&graph);
    comtrace_relationship_graph_init(&graph);

    identity.process_id = 300U;
    identity.thread_id = 301U;
    if (comtrace_relationship_graph_add_event(
            &graph,
            &identity,
            NULL
        ) != COMTRACE_GRAPH_SUCCESS) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    timeline.records[0].process_id = 400U;
    timeline.records[0].thread_id = 401U;
    identity.process_id = 400U;
    identity.thread_id = 401U;

    if (comtrace_relationship_graph_add_rpc_timeline(
            &graph,
            &timeline,
            NULL
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_event(
            &graph,
            &identity,
            NULL
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_node_count(
            &graph,
            COMTRACE_GRAPH_NODE_PROCESS
        ) != 2U ||
        comtrace_relationship_graph_node_count(
            &graph,
            COMTRACE_GRAPH_NODE_THREAD
        ) != 2U ||
        comtrace_relationship_graph_edge_count(
            &graph,
            COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD
        ) != 2U) {
        free(timeline.records);
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    free(timeline.records);
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_protocol_node_identity_and_validation(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    GUID activity;
    size_t first;
    size_t second;
    size_t third;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&activity, sizeof(activity));
    activity.Data1 = 11U;

    if (comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_ACTIVITY, 0U, 0U,
            &activity, 0ULL, 0ULL, FALSE, &first
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_ACTIVITY, 0U, 0U,
            &activity, 0ULL, 0ULL, FALSE, &second
        ) != COMTRACE_GRAPH_SUCCESS ||
        first != second ||
        comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_ACTIVITY, 0U, 0U,
            NULL, 0ULL, 0ULL, FALSE, &third
        ) != COMTRACE_GRAPH_INVALID_ARGUMENT ||
        comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_RPC_INTERFACE, 0U, 0U,
            NULL, 0ULL, 0ULL, FALSE, &third
        ) != COMTRACE_GRAPH_INVALID_ARGUMENT ||
        comtrace_relationship_graph_add_protocol_node(
            &graph, (COMTRACE_GRAPH_NODE_TYPE)999, 0U, 0U,
            NULL, 0ULL, 0ULL, FALSE, &third
        ) != COMTRACE_GRAPH_INVALID_ARGUMENT) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    if (comtrace_relationship_graph_add_protocol_edge(
            &graph,
            (COMTRACE_GRAPH_EDGE_TYPE)999,
            first,
            first
        ) != COMTRACE_GRAPH_INVALID_ARGUMENT ||
        graph.edge_count != 0U) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    if (comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION, 100U, 1U,
            NULL, 55ULL, 7ULL, TRUE, &first
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION, 100U, 2U,
            NULL, 55ULL, 7ULL, TRUE, &second
        ) != COMTRACE_GRAPH_SUCCESS ||
        first != second ||
        comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION, 101U, 1U,
            NULL, 55ULL, 7ULL, TRUE, &third
        ) != COMTRACE_GRAPH_SUCCESS ||
        first == third) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    if (comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION,
            0U, 0U, NULL, 77ULL, 0ULL, FALSE, &first
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION,
            999U, 888U, NULL, 77ULL, 0ULL, FALSE, &second
        ) != COMTRACE_GRAPH_SUCCESS ||
        first != second ||
        comtrace_relationship_graph_node_count(
            &graph, COMTRACE_GRAPH_NODE_ACTIVITY
        ) != 1U ||
        comtrace_relationship_graph_node_count(
            &graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION
        ) != 2U ||
        comtrace_relationship_graph_node_count(
            &graph, COMTRACE_GRAPH_NODE_DDE_TRANSACTION_CORRELATION
        ) != 1U) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_protocol_timeline_storage_validation(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_RPC_TIMELINE rpc;
    COMTRACE_DDE_TIMELINE dde;
    COMTRACE_OLE_TIMELINE ole;

    comtrace_relationship_graph_init(&graph);
    ZeroMemory(&rpc, sizeof(rpc));
    ZeroMemory(&dde, sizeof(dde));
    ZeroMemory(&ole, sizeof(ole));

    rpc.record_count = 1U;
    dde.record_count = 1U;
    ole.record_count = 1U;

    if (comtrace_relationship_graph_add_rpc_timeline(
            &graph, &rpc, NULL
        ) != COMTRACE_GRAPH_INVALID_ARGUMENT ||
        comtrace_relationship_graph_add_dde_timeline(
            &graph, &dde, NULL
        ) != COMTRACE_GRAPH_INVALID_ARGUMENT ||
        comtrace_relationship_graph_add_ole_timeline(
            &graph, &ole, NULL
        ) != COMTRACE_GRAPH_INVALID_ARGUMENT) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    ZeroMemory(&dde, sizeof(dde));
    dde.exchange_count = 1U;
    if (comtrace_relationship_graph_add_dde_timeline(
            &graph, &dde, NULL
        ) != COMTRACE_GRAPH_INVALID_ARGUMENT) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

static int test_graph_indexes_rebuild_after_growth(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    size_t process_index;
    size_t thread_index;
    size_t duplicate_index;
    size_t index;

    comtrace_relationship_graph_init(&graph);

    if (comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_PROCESS, 1000U, 0U,
            NULL, 0ULL, 0ULL, FALSE, &process_index
        ) != COMTRACE_GRAPH_SUCCESS) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    for (index = 1U; index <= 20U; ++index) {
        if (comtrace_relationship_graph_add_protocol_node(
                &graph, COMTRACE_GRAPH_NODE_THREAD, 1000U,
                (DWORD)index, NULL, 0ULL, 0ULL, FALSE, &thread_index
            ) != COMTRACE_GRAPH_SUCCESS ||
            comtrace_relationship_graph_add_protocol_edge(
                &graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD,
                process_index, thread_index
            ) != COMTRACE_GRAPH_SUCCESS) {
            comtrace_relationship_graph_destroy(&graph);
            return 0;
        }
    }

    for (index = 1U; index <= 20U; ++index) {
        if (comtrace_relationship_graph_add_protocol_node(
                &graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION,
                2000U, 0U, NULL, (ULONGLONG)index,
                0ULL, FALSE, &thread_index
            ) != COMTRACE_GRAPH_SUCCESS) {
            comtrace_relationship_graph_destroy(&graph);
            return 0;
        }
    }

    if (comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_THREAD, 1000U, 1U,
            NULL, 0ULL, 0ULL, FALSE, &duplicate_index
        ) != COMTRACE_GRAPH_SUCCESS ||
        duplicate_index == process_index ||
        comtrace_relationship_graph_add_protocol_edge(
            &graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD,
            process_index, duplicate_index
        ) != COMTRACE_GRAPH_SUCCESS ||
        graph.node_index_capacity < 64U ||
        graph.edge_index_capacity < 64U ||
        comtrace_relationship_graph_node_count(
            &graph, COMTRACE_GRAPH_NODE_THREAD
        ) != 20U ||
        comtrace_relationship_graph_node_count(
            &graph, COMTRACE_GRAPH_NODE_DDE_CONVERSATION
        ) != 20U ||
        comtrace_relationship_graph_edge_count(
            &graph, COMTRACE_GRAPH_EDGE_PROCESS_OWNS_THREAD
        ) != 20U) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }

    comtrace_relationship_graph_destroy(&graph);
    return 1;
}


static int test_protocol_mutations_are_atomic_on_reserve_failure(void)
{
    COMTRACE_RELATIONSHIP_GRAPH graph;
    COMTRACE_RPC_TIMELINE rpc;
    COMTRACE_RPC_TIMELINE_RECORD rpc_record;
    COMTRACE_DDE_TIMELINE dde;
    COMTRACE_DDE_TIMELINE_RECORD dde_record;
    COMTRACE_OLE_TIMELINE ole;
    COMTRACE_OLE_TIMELINE_RECORD ole_record;
    size_t sentinel_index;
    size_t rpc_index;
    size_t call_index;
    size_t operation_index;
    size_t object_index;
    GUID activity_id;

    ZeroMemory(&rpc, sizeof(rpc));
    ZeroMemory(&rpc_record, sizeof(rpc_record));
    ZeroMemory(&dde, sizeof(dde));
    ZeroMemory(&dde_record, sizeof(dde_record));
    ZeroMemory(&ole, sizeof(ole));
    ZeroMemory(&ole_record, sizeof(ole_record));
    ZeroMemory(&activity_id, sizeof(activity_id));
    activity_id.Data1 = 100U;

    comtrace_relationship_graph_init(&graph);
    if (comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_PROCESS, 900U, 0U,
            NULL, 0ULL, 0ULL, FALSE, &sentinel_index
        ) != COMTRACE_GRAPH_SUCCESS) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    graph.nodes[sentinel_index].label[0] = L'S';
    graph.nodes[sentinel_index].label[1] = L'\0';
    rpc_record.process_id = 100U;
    rpc_record.thread_id = 101U;
    rpc_record.has_start = TRUE;
    rpc.records = &rpc_record;
    rpc.record_count = 1U;
    comtrace_relationship_graph_test_fail_next_reserve();
    if (comtrace_relationship_graph_add_rpc_timeline(&graph, &rpc, NULL) !=
            COMTRACE_GRAPH_ALLOCATION_FAILED ||
        graph.node_count != 1U || graph.edge_count != 0U ||
        graph.nodes[sentinel_index].label[0] != L'S') {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    comtrace_relationship_graph_destroy(&graph);

    comtrace_relationship_graph_init(&graph);
    if (comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_PROCESS, 900U, 0U,
            NULL, 0ULL, 0ULL, FALSE, &sentinel_index
        ) != COMTRACE_GRAPH_SUCCESS) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    graph.nodes[sentinel_index].label[0] = L'S';
    graph.nodes[sentinel_index].label[1] = L'\0';
    dde_record.process_id = 200U;
    dde_record.thread_id = 201U;
    dde_record.transaction_instance_id = 202ULL;
    dde.records = &dde_record;
    dde.record_count = 1U;
    comtrace_relationship_graph_test_fail_next_reserve();
    if (comtrace_relationship_graph_add_dde_timeline(&graph, &dde, NULL) !=
            COMTRACE_GRAPH_ALLOCATION_FAILED ||
        graph.node_count != 1U || graph.edge_count != 0U ||
        graph.nodes[sentinel_index].label[0] != L'S') {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    comtrace_relationship_graph_destroy(&graph);

    comtrace_relationship_graph_init(&graph);
    if (comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_PROCESS, 900U, 0U,
            NULL, 0ULL, 0ULL, FALSE, &sentinel_index
        ) != COMTRACE_GRAPH_SUCCESS) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    graph.nodes[sentinel_index].label[0] = L'S';
    graph.nodes[sentinel_index].label[1] = L'\0';
    ole_record.process_id = 300U;
    ole_record.thread_id = 301U;
    ole_record.has_start = TRUE;
    ole_record.has_activity_id = TRUE;
    ole_record.activity_id = activity_id;
    ole.records = &ole_record;
    ole.record_count = 1U;
    comtrace_relationship_graph_test_fail_next_reserve();
    if (comtrace_relationship_graph_add_ole_timeline(&graph, &ole, NULL) !=
            COMTRACE_GRAPH_ALLOCATION_FAILED ||
        graph.node_count != 1U || graph.edge_count != 0U ||
        graph.nodes[sentinel_index].label[0] != L'S') {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    comtrace_relationship_graph_destroy(&graph);

    comtrace_relationship_graph_init(&graph);
    if (comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_RPC_CALL, 400U, 0U,
            NULL, 1ULL, 0ULL, FALSE, &rpc_index
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_CALL, 0U, 0U,
            NULL, 2ULL, 0ULL, FALSE, &call_index
        ) != COMTRACE_GRAPH_SUCCESS) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    graph.nodes[rpc_index].guid = activity_id;
    graph.nodes[rpc_index].has_guid = TRUE;
    graph.nodes[rpc_index].related_guid.Data1 = 101U;
    graph.nodes[rpc_index].has_related_guid = TRUE;
    graph.nodes[call_index].guid = activity_id;
    graph.nodes[call_index].has_guid = TRUE;
    graph.nodes[call_index].related_guid.Data1 = 101U;
    graph.nodes[call_index].has_related_guid = TRUE;
    comtrace_relationship_graph_test_fail_next_reserve();
    if (comtrace_relationship_graph_link_rpc_com_calls(&graph) !=
            COMTRACE_GRAPH_ALLOCATION_FAILED ||
        graph.edge_count != 0U) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    comtrace_relationship_graph_destroy(&graph);

    comtrace_relationship_graph_init(&graph);
    if (comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_OLE_OPERATION, 500U, 0U,
            &activity_id, 1ULL, 0ULL, FALSE, &operation_index
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_CALL, 0U, 0U,
            NULL, 2ULL, 0ULL, FALSE, &call_index
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_protocol_node(
            &graph, COMTRACE_GRAPH_NODE_COM_OBJECT, 500U, 0U,
            NULL, 3ULL, 0ULL, FALSE, &object_index
        ) != COMTRACE_GRAPH_SUCCESS ||
        comtrace_relationship_graph_add_protocol_edge(
            &graph, COMTRACE_GRAPH_EDGE_CALL_USES_OBJECT,
            call_index, object_index
        ) != COMTRACE_GRAPH_SUCCESS) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    graph.nodes[call_index].guid = activity_id;
    graph.nodes[call_index].has_guid = TRUE;
    graph.nodes[object_index].has_data_object_iid = TRUE;
    comtrace_relationship_graph_test_fail_next_reserve();
    if (comtrace_relationship_graph_link_ole_data_objects(&graph) !=
            COMTRACE_GRAPH_ALLOCATION_FAILED ||
        graph.edge_count != 1U) {
        comtrace_relationship_graph_destroy(&graph);
        return 0;
    }
    comtrace_relationship_graph_destroy(&graph);
    return 1;
}

int main(void)
{
    if (!test_protocol_mutations_are_atomic_on_reserve_failure()) {
        fwprintf(stderr, L"Protocol graph allocation failure atomicity test failed.");
        return 1;
    }
    if (!test_graph_indexes_rebuild_after_growth()) {
        fwprintf(stderr, L"Relationship graph index growth test failed.\n");
        return 1;
    }
    if (!test_protocol_node_identity_and_validation()) {
        fwprintf(stderr, L"Protocol graph node identity test failed.\n");
        return 1;
    }
    if (!test_protocol_timeline_storage_validation()) {
        fwprintf(stderr, L"Protocol graph timeline storage validation test failed.\n");
        return 1;
    }
    if (!test_rpc_pair()) {
        fwprintf(stderr, L"RPC relationship graph test failed.\n");
        return 1;
    }
    if (!test_dde_exchange()) {
        fwprintf(stderr, L"DDE relationship graph test failed.\n");
        return 1;
    }
    if (!test_ole_operation()) {
        fwprintf(stderr, L"OLE relationship graph test failed.\n");
        return 1;
    }
    if (!test_ole_operation_without_terminator()) {
        fwprintf(stderr, L"OLE operation bounded label test failed.\n");
        return 1;
    }
    if (!test_ole_related_activity()) {
        fwprintf(stderr, L"OLE related activity graph test failed.\n");
        return 1;
    }
    if (!test_ole_data_object_link()) {
        fwprintf(stderr, L"OLE DataObject graph link test failed.\n");
        return 1;
    }
    if (!test_ole_data_object_link_rejects_ambiguity()) {
        fwprintf(stderr, L"Ambiguous OLE DataObject graph test failed.\n");
        return 1;
    }
    if (!test_rpc_com_call_link()) {
        fwprintf(stderr, L"RPC to COM graph link test failed.\n");
        return 1;
    }
    if (!test_rpc_interface_uuid_does_not_override_activity_mismatch()) {
        fwprintf(stderr, L"RPC interface UUID overrode mismatched COM ActivityId.\n");
        return 1;
    }
    if (!test_ambiguous_cross_layer_links_are_not_created()) {
        fwprintf(stderr, L"Ambiguous graph links test failed.\n");
        return 1;
    }
    if (!test_rpc_request_response_chain()) {
        fwprintf(stderr, L"RPC request/response graph chain test failed.\n");
        return 1;
    }
    if (!test_protocol_and_com_nodes_share_indexes()) {
        fwprintf(stderr, L"Protocol and COM graph index consistency test failed.\n");
        return 1;
    }
    wprintf(L"RPC, DDE and OLE relationship graph tests passed.\n");
    return 0;
}
