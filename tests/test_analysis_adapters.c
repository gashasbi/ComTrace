#include "analysis_adapters.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>







static int test_registry_catalog_adapter(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "registry-source", "registry", "registry-scan" };
    COMTRACE_COM_REGISTRY_CATALOG catalog;
    COMTRACE_COM_REGISTRY_ENTRY entry;
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;
    memset(&catalog, 0, sizeof(catalog));
    memset(&entry, 0, sizeof(entry));
    entry.kind = COMTRACE_COM_REGISTRY_CLSID;
    entry.hive = COMTRACE_COM_REGISTRY_HKLM;
    entry.registry_view = COMTRACE_COM_REGISTRY_VIEW_64;
    entry.identifier.Data1 = 0x12345678UL;
    wcscpy_s(entry.display_name, 512U, L"Example COM Class");
    wcscpy_s(entry.prog_id, 256U, L"Example.Component");
    wcscpy_s(entry.inproc_server32, 1024U, L"C:\\Example\\component.dll");
    wcscpy_s(entry.threading_model, 64U, L"Both");
    wcscpy_s(entry.source_path, 512U, L"HKLM\\Software\\Classes\\CLSID");
    entry.present_fields = 31U;
    catalog.entries = &entry;
    catalog.count = 1U;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_set_metadata(&document, "registry-adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_add_registry_catalog(&document, &catalog, "registry-source");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "Example COM Class") == NULL ||
        strstr(json, "component.dll") == NULL ||
        strstr(json, "\"registry_view\":\"64\"") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return 1;
}

static int test_lifetime_analysis_adapter(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "lifetime-source", "runtime_instrumentation", "lifetime.etl" };
    COMTRACE_COM_LIFETIME_ANALYSIS analysis;
    COMTRACE_LIFETIME_EVENT event;
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;
    memset(&event, 0, sizeof(event));
    comtrace_analysis_document_init(&document);
    comtrace_lifetime_analysis_init(&analysis);
    event.type = COMTRACE_LIFETIME_EVENT_CREATED;
    event.process_id = 100U;
    event.object_instance_id = 200ULL;
    event.timestamp = 1000ULL;
    event.has_class_id = TRUE;
    event.class_id.Data1 = 0x12345678UL;
    event.has_interface_id = TRUE;
    event.interface_id.Data1 = 0x87654321UL;
    event.has_initial_reference_count = TRUE;
    event.initial_reference_count = 1U;
    if (comtrace_lifetime_analysis_add_event(&analysis, &event, NULL) != COMTRACE_LIFETIME_SUCCESS)
        goto failure;
    event.type = COMTRACE_LIFETIME_EVENT_NATIVE_IDENTITY_BOUND;
    event.timestamp = 1100ULL;
    event.has_native_object_id = TRUE;
    event.native_object_id = 300ULL;
    event.has_native_ipid = TRUE;
    event.native_ipid.Data1 = 0xABCDEF01UL;
    if (comtrace_lifetime_analysis_add_event(&analysis, &event, NULL) != COMTRACE_LIFETIME_SUCCESS)
        goto failure;
    status = comtrace_analysis_document_set_metadata(&document, "lifetime-adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_add_lifetime_analysis(&document, &analysis, "lifetime-source", "etw_qpc");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "\"lifetime_object_has_clsid\"") == NULL ||
        strstr(json, "\"lifetime_object_exposes_iid\"") == NULL ||
        strstr(json, "\"object_has_ipid\"") == NULL) {
        comtrace_analysis_json_free(json);
        goto failure;
    }
    comtrace_analysis_json_free(json);
    comtrace_lifetime_analysis_destroy(&analysis);
    comtrace_analysis_document_destroy(&document);
    return 1;
failure:
    comtrace_lifetime_analysis_destroy(&analysis);
    comtrace_analysis_document_destroy(&document);
    return 0;
}

static int test_dde_timeline_adapter(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "dde-source", "etl", "dde.etl" };
    COMTRACE_DDE_TIMELINE timeline;
    COMTRACE_DDE_TIMELINE_EVENT event;
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;
    comtrace_analysis_document_init(&document);
    comtrace_dde_timeline_init(&timeline);
    memset(&event, 0, sizeof(event));
    event.type = COMTRACE_DDE_TIMELINE_TRANSACTION_STARTED;
    event.process_id = 10U;
    event.thread_id = 20U;
    event.dde_instance_id = 30U;
    event.timestamp = 100ULL;
    event.conversation_id = 40ULL;
    event.transaction_instance_id = 50ULL;
    event.transaction_correlation_id = 60ULL;
    event.role = COMTRACE_DDE_ROLE_CLIENT;
    event.item = L"Item";
    event.service = L"Service";
    event.topic = L"Topic";
    if (comtrace_dde_timeline_add_event(&timeline, &event) != COMTRACE_DDE_TIMELINE_SUCCESS)
        goto failure;
    event.type = COMTRACE_DDE_TIMELINE_TRANSACTION_COMPLETED;
    event.timestamp = 150ULL;
    event.succeeded = TRUE;
    if (comtrace_dde_timeline_add_event(&timeline, &event) != COMTRACE_DDE_TIMELINE_SUCCESS)
        goto failure;
    status = comtrace_analysis_document_set_metadata(&document, "dde-adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_add_dde_timeline(&document, &timeline, "dde-source", "etw_qpc");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "\"Item\"") == NULL || strstr(json, "\"dde_transaction\"") == NULL) {
        comtrace_analysis_json_free(json);
        goto failure;
    }
    comtrace_analysis_json_free(json);
    comtrace_dde_timeline_destroy(&timeline);
    comtrace_analysis_document_destroy(&document);
    return 1;
failure:
    comtrace_dde_timeline_destroy(&timeline);
    comtrace_analysis_document_destroy(&document);
    return 0;
}

static int test_rpc_and_ole_timeline_adapters(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "timeline-source", "etl", "timeline.etl" };
    COMTRACE_RPC_TIMELINE rpc;
    COMTRACE_RPC_TIMELINE_EVENT rpc_event;
    COMTRACE_OLE_TIMELINE ole;
    COMTRACE_OLE_TIMELINE_EVENT ole_event;
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;
    comtrace_analysis_document_init(&document);
    comtrace_rpc_timeline_init(&rpc);
    comtrace_ole_timeline_init(&ole);
    memset(&rpc_event, 0, sizeof(rpc_event));
    rpc_event.operation = L"RpcClientCall";
    rpc_event.phase = COMTRACE_RPC_TIMELINE_PHASE_START;
    rpc_event.process_id = 10U;
    rpc_event.thread_id = 20U;
    rpc_event.timestamp = 500ULL;
    rpc_event.protocol = L"ncalrpc";
    rpc_event.endpoint = L"epmapper";
    if (comtrace_rpc_timeline_add_event(&rpc, &rpc_event) != COMTRACE_RPC_TIMELINE_SUCCESS)
        goto failure;
    rpc_event.phase = COMTRACE_RPC_TIMELINE_PHASE_STOP;
    rpc_event.timestamp = 700ULL;
    if (comtrace_rpc_timeline_add_event(&rpc, &rpc_event) != COMTRACE_RPC_TIMELINE_SUCCESS)
        goto failure;

    memset(&ole_event, 0, sizeof(ole_event));
    ole_event.operation = L"GetData";
    ole_event.phase = COMTRACE_OLE_TIMELINE_PHASE_START;
    ole_event.process_id = 10U;
    ole_event.thread_id = 20U;
    ole_event.timestamp = 800ULL;
    if (comtrace_ole_timeline_add_event(&ole, &ole_event) != COMTRACE_OLE_TIMELINE_SUCCESS)
        goto failure;
    ole_event.phase = COMTRACE_OLE_TIMELINE_PHASE_STOP;
    ole_event.timestamp = 900ULL;
    if (comtrace_ole_timeline_add_event(&ole, &ole_event) != COMTRACE_OLE_TIMELINE_SUCCESS)
        goto failure;

    status = comtrace_analysis_document_set_metadata(&document, "rpc-ole-adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_add_rpc_timeline(&document, &rpc, "timeline-source", "etw_qpc");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_add_ole_timeline(&document, &ole, "timeline-source", "etw_qpc");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "\"RpcClientCall\"") == NULL || strstr(json, "\"GetData\"") == NULL) {
        comtrace_analysis_json_free(json);
        goto failure;
    }
    comtrace_analysis_json_free(json);
    comtrace_rpc_timeline_destroy(&rpc);
    comtrace_ole_timeline_destroy(&ole);
    comtrace_analysis_document_destroy(&document);
    return 1;

failure:
    comtrace_rpc_timeline_destroy(&rpc);
    comtrace_ole_timeline_destroy(&ole);
    comtrace_analysis_document_destroy(&document);
    return 0;
}

static int test_com_timeline_adapter(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "com-source", "etl", "com.etl" };
    COMTRACE_TIMELINE timeline;
    COMTRACE_TIMELINE_EVENT event;
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;
    comtrace_analysis_document_init(&document);
    comtrace_timeline_init(&timeline);
    memset(&event, 0, sizeof(event));
    event.operation = L"CoCreateInstance";
    event.phase = COMTRACE_TIMELINE_PHASE_START;
    event.has_call_trace_id = TRUE;
    event.call_trace_id = 77ULL;
    event.process_id = 100U;
    event.thread_id = 200U;
    event.timestamp = 1000ULL;
    if (comtrace_timeline_add_event(&timeline, &event) != COMTRACE_TIMELINE_SUCCESS) {
        comtrace_timeline_destroy(&timeline);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    event.phase = COMTRACE_TIMELINE_PHASE_STOP;
    event.timestamp = 1250ULL;
    event.has_hresult = TRUE;
    event.hresult = S_OK;
    if (comtrace_timeline_add_event(&timeline, &event) != COMTRACE_TIMELINE_SUCCESS) {
        comtrace_timeline_destroy(&timeline);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    status = comtrace_analysis_document_set_metadata(&document, "com-adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_com_timeline(&document, &timeline, "com-source", "etw_qpc");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "\"CoCreateInstance\"") == NULL ||
        strstr(json, "\"call_trace_id\":\"77\"") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_timeline_destroy(&timeline);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_timeline_destroy(&timeline);
    comtrace_analysis_document_destroy(&document);
    return 1;
}

static int test_relationship_graph_adapter(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "graph-source", "ctra", "graph.ctra" };
    COMTRACE_RELATIONSHIP_GRAPH graph;
    char *json = NULL;
    size_t json_length = 0U;
    COMTRACE_ANALYSIS_STATUS status;
    memset(&graph, 0, sizeof(graph));
    graph.nodes = (COMTRACE_GRAPH_NODE *)calloc(2U, sizeof(*graph.nodes));
    graph.edges = (COMTRACE_GRAPH_EDGE *)calloc(1U, sizeof(*graph.edges));
    if (graph.nodes == NULL || graph.edges == NULL) {
        free(graph.nodes);
        free(graph.edges);
        return 0;
    }
    graph.node_count = 2U;
    graph.edge_count = 1U;
    graph.nodes[0].type = COMTRACE_GRAPH_NODE_PROCESS;
    graph.nodes[0].process_id = 100U;
    graph.nodes[0].observation_count = 3U;
    graph.nodes[0].label[0] = L'P';
    graph.nodes[0].label[1] = L'1';
    graph.nodes[1].type = COMTRACE_GRAPH_NODE_PROCESS;
    graph.nodes[1].process_id = 200U;
    graph.nodes[1].observation_count = 2U;
    graph.edges[0].type = COMTRACE_GRAPH_EDGE_PROCESS_CALLS_PROCESS;
    graph.edges[0].source_index = 0U;
    graph.edges[0].target_index = 1U;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_set_metadata(&document, "graph-adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_relationship_graph(&document, &graph, "graph-source");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "\"process_calls_process\"") == NULL ||
        strstr(json, "\"graph_node_type\":\"process\"") == NULL) {
        comtrace_analysis_json_free(json);
        free(graph.nodes);
        free(graph.edges);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    free(graph.nodes);
    free(graph.edges);
    comtrace_analysis_document_destroy(&document);
    return 1;
}


static int test_trace_comparison_adapter(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT left = { "left-trace", "ctra", "left.ctra" };
    COMTRACE_ANALYSIS_SOURCE_INPUT right = { "right-trace", "ctra", "right.ctra" };
    COMTRACE_TRACE_COMPARISON comparison;
    COMTRACE_EVENT_TYPE_DIFF event_diff;
    COMTRACE_OBJECT_DIFF object_diff;
    COMTRACE_LIFETIME_OBJECT_DIFF lifetime_diff;
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;

    memset(&comparison, 0, sizeof(comparison));
    memset(&event_diff, 0, sizeof(event_diff));
    memset(&object_diff, 0, sizeof(object_diff));
    memset(&lifetime_diff, 0, sizeof(lifetime_diff));
    event_diff.provider_id.Data1 = 0x12345678UL;
    event_diff.descriptor.Id = 7U;
    event_diff.left_count = 10ULL;
    event_diff.right_count = 12ULL;
    comparison.event_type_diffs = &event_diff;
    comparison.event_type_diff_count = 1U;
    object_diff.process_id = 100U;
    object_diff.has_process_generation = TRUE;
    object_diff.process_generation = 2ULL;
    object_diff.object_id = 300ULL;
    object_diff.present_in_left = TRUE;
    object_diff.present_in_right = FALSE;
    object_diff.changed_fields = 1U;
    comparison.object_diffs = &object_diff;
    comparison.object_diff_count = 1U;
    lifetime_diff.process_id = 100U;
    lifetime_diff.object_instance_id = 500ULL;
    lifetime_diff.has_instrumentation_id = TRUE;
    lifetime_diff.instrumentation_id.Data1 = 0xABCDEF01UL;
    lifetime_diff.present_in_left = FALSE;
    lifetime_diff.present_in_right = TRUE;
    lifetime_diff.changed_fields = 2U;
    comparison.lifetime_object_diffs = &lifetime_diff;
    comparison.lifetime_object_diff_count = 1U;
    comparison.added_event_types = 1ULL;
    comparison.added_objects = 1ULL;
    comparison.added_lifetime_objects = 1ULL;
    comparison.left.total_events = 100ULL;
    comparison.right.total_events = 120ULL;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_set_metadata(&document, "trace-compare-adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_add_source(&document, &left);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_add_source(&document, &right);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_trace_comparison(&document, &comparison, "left-trace", "right-trace");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "trace_event_type_diff") == NULL ||
        strstr(json, "trace_object_diff") == NULL ||
        strstr(json, "trace_lifetime_object_diff") == NULL ||
        strstr(json, "left-trace") == NULL || strstr(json, "right-trace") == NULL) {
        fprintf(stderr, "trace compare status=%d json=%p length=%zu sources=%zu entities=%zu evidence=%zu\\n",
            (int)status, (void *)json, json_length, document.source_count,
            document.entity_count, document.evidence_count);
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return 1;
}



static int test_rpc_endpoint_catalog_adapter(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "rpc-source", "etl", "rpc.etl" };
    COMTRACE_RPC_ENDPOINT_CATALOG catalog;
    COMTRACE_RPC_ENDPOINT_RECORD record;
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;

    memset(&catalog, 0, sizeof(catalog));
    memset(&record, 0, sizeof(record));
    record.event_process_id = 777U;
    record.interface_uuid.Data1 = 0x87654321UL;
    wcscpy_s(record.protocol, _countof(record.protocol), L"ncacn_ip_tcp");
    wcscpy_s(record.endpoint, _countof(record.endpoint), L"135");
    record.location = COMTRACE_RPC_ENDPOINT_LOCATION_NETWORK;
    record.register_timestamp = 1234567ULL;
    record.unregister_timestamp = 1239999ULL;
    record.observation_count = 2ULL;
    record.has_registration = TRUE;
    record.has_unregistration = TRUE;
    record.is_active = FALSE;
    catalog.records = &record;
    catalog.record_count = 1U;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_set_metadata(&document, "rpc-endpoint-adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_rpc_endpoint_catalog(&document, &catalog, "rpc-source", 10000000ULL, "etw_qpc");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "ncacn_ip_tcp") == NULL || strstr(json, "\"location\":\"network\"") == NULL ||
        strstr(json, "\"interface_uuid\":\"87654321-0000-0000-0000-000000000000\"") == NULL ||
        strstr(json, "register_timestamp=1234567") == NULL ||
        strstr(json, "unregister_timestamp=1239999") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return 1;
}

static int test_raw_event_record_adapter(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "etl-source", "etl", "capture.etl" };
    EVENT_RECORD record;
    BYTE payload[4] = { 0x10U, 0x20U, 0x30U, 0xffU };
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;
    COMTRACE_ANALYSIS_DOCUMENT parsed;

    memset(&record, 0, sizeof(record));
    record.EventHeader.ProviderId.Data1 = 0x12345678UL;
    record.EventHeader.EventDescriptor.Id = 42U;
    record.EventHeader.EventDescriptor.Version = 2U;
    record.EventHeader.EventDescriptor.Opcode = 3U;
    record.EventHeader.ProcessId = 4242U;
    record.EventHeader.ThreadId = 99U;
    record.EventHeader.TimeStamp.QuadPart = 1234567LL;
    record.UserData = payload;
    record.UserDataLength = (USHORT)sizeof(payload);

    comtrace_analysis_document_init(&document);
    comtrace_analysis_document_init(&parsed);
    status = comtrace_analysis_document_set_metadata(&document, "raw-event-adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_raw_event_record(&document, &record, "etl-source", 7ULL, 10000000ULL, "etw_qpc");
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        record.EventHeader.TimeStamp.QuadPart = 1234568LL;
        status = comtrace_analysis_add_raw_event_record(
            &document, &record, "etl-source", 8ULL, 0ULL, "etw_cpu_cycle");
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_from_json(json, json_length, &parsed);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
        strstr(json, "\"etl-event-7\"") == NULL ||
        strstr(json, "hex:102030ff") == NULL ||
        strstr(json, "\"timestamp\":{\"value\":1234567,\"clock_domain\":\"etw_qpc\",\"frequency\":10000000}") == NULL ||
        strstr(json, "\"timestamp\":{\"value\":1234568,\"clock_domain\":\"etw_cpu_cycle\"}") == NULL ||
        parsed.evidence_count != 2U) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&parsed);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&parsed);
    comtrace_analysis_document_destroy(&document);
    return 1;
}

static int test_image_lifecycle_adapter(void)
{
    static const GUID image_provider_id = {
        0x2cb15d1d, 0x5fc1, 0x11d2,
        { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x11, 0xf5, 0x18 }
    };
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "etl-source", "etl", "capture.etl" };
    COMTRACE_PROCESS_LIFECYCLE_CATALOG process_catalog;
    COMTRACE_PROCESS_EVENT process_event;
    COMTRACE_IMAGE_LIFECYCLE_CATALOG image_catalog;
    COMTRACE_IMAGE_EVENT image_event;
    EVENT_RECORD raw_record;
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;

    comtrace_analysis_document_init(&document);
    comtrace_process_lifecycle_catalog_init(&process_catalog);
    comtrace_image_lifecycle_catalog_init(&image_catalog);
    memset(&process_event, 0, sizeof(process_event));
    process_event.process_id = 4242U;
    process_event.timestamp = 100LL;
    process_event.type = COMTRACE_PROCESS_EVENT_START;
    if (comtrace_process_lifecycle_catalog_add(&process_catalog, &process_event) !=
        COMTRACE_PROCESS_LIFECYCLE_SUCCESS) goto failure;
    process_event.timestamp = 300LL;
    process_event.type = COMTRACE_PROCESS_EVENT_END;
    if (comtrace_process_lifecycle_catalog_add(&process_catalog, &process_event) !=
        COMTRACE_PROCESS_LIFECYCLE_SUCCESS) goto failure;

    memset(&raw_record, 0, sizeof(raw_record));
    raw_record.EventHeader.ProviderId = image_provider_id;
    raw_record.EventHeader.EventDescriptor.Id = 5U;
    raw_record.EventHeader.ProcessId = 4242U;
    raw_record.EventHeader.TimeStamp.QuadPart = 200LL;

    memset(&image_event, 0, sizeof(image_event));
    image_event.type = COMTRACE_IMAGE_EVENT_LOAD;
    image_event.process_id = 4242U;
    image_event.image_base = 0x7ff00000ULL;
    image_event.image_size = 0x10000ULL;
    image_event.timestamp = 200LL;
    image_event.record_index = 7ULL;
    image_event.image_path = L"C:\\sample.dll";
    if (comtrace_image_lifecycle_catalog_add(&image_catalog, &image_event) !=
        COMTRACE_IMAGE_LIFECYCLE_SUCCESS) goto failure;

    raw_record.EventHeader.ProcessId = 999U;
    raw_record.EventHeader.TimeStamp.QuadPart = 220LL;
    image_event.type = COMTRACE_IMAGE_EVENT_UNLOAD;
    image_event.process_id = 999U;
    image_event.timestamp = 220LL;
    image_event.record_index = 8ULL;
    if (comtrace_image_lifecycle_catalog_add(&image_catalog, &image_event) !=
        COMTRACE_IMAGE_LIFECYCLE_SUCCESS) goto failure;

    status = comtrace_analysis_document_set_metadata(
        &document, "image-lifecycle-adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_raw_event_record(
            &document, &raw_record, "etl-source", 7ULL, 10000000ULL, "etw_qpc");
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        raw_record.EventHeader.ProcessId = 999U;
        status = comtrace_analysis_add_raw_event_record(
            &document, &raw_record, "etl-source", 8ULL, 10000000ULL, "etw_qpc");
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_process_lifecycle(
            &document, &process_catalog, "etl-source");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_image_lifecycle(
            &document, &image_catalog, &process_catalog);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_to_json(&document, &json, &json_length);

    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "runtime-module-event-7") == NULL ||
        strstr(json, "runtime-module-event-8") == NULL ||
        strstr(json, "sample.dll") == NULL ||
        strstr(json, "process_observes_runtime_module") == NULL ||
        strstr(json, "process-module-observation-7") == NULL ||
        strstr(json, "process-module-observation-8") != NULL ||
        strstr(json, "process_generation") == NULL) {
        goto failure;
    }

    comtrace_analysis_json_free(json);
    comtrace_image_lifecycle_catalog_destroy(&image_catalog);
    comtrace_process_lifecycle_catalog_destroy(&process_catalog);
    comtrace_analysis_document_destroy(&document);
    return 1;

failure:
    comtrace_analysis_json_free(json);
    comtrace_image_lifecycle_catalog_destroy(&image_catalog);
    comtrace_process_lifecycle_catalog_destroy(&process_catalog);
    comtrace_analysis_document_destroy(&document);
    return 0;
}

int main(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "etl-source", "etl", "capture.etl" };
    COMTRACE_PROCESS_LIFECYCLE_CATALOG catalog;
    COMTRACE_PROCESS_EVENT event;
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;

    comtrace_analysis_document_init(&document);
    comtrace_process_lifecycle_catalog_init(&catalog);
    memset(&event, 0, sizeof(event));
    event.process_id = 4242U;
    event.parent_process_id = 1000U;
    event.has_parent_process_id = TRUE;
    event.timestamp = 1234567LL;
    event.type = COMTRACE_PROCESS_EVENT_START;

    status = comtrace_analysis_document_set_metadata(&document, "adapter-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS &&
        comtrace_process_lifecycle_catalog_add(&catalog, &event) != COMTRACE_PROCESS_LIFECYCLE_SUCCESS)
        status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_process_lifecycle(&document, &catalog, "etl-source");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_to_json(&document, &json, &json_length);

    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "\"process_id\":\"4242\"") == NULL ||
        strstr(json, "\"parent_process_id\":\"1000\"") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_process_lifecycle_catalog_destroy(&catalog);
        comtrace_analysis_document_destroy(&document);
        fputs("Process lifecycle adapter test failed\n", stderr);
        return 1;
    }

    comtrace_analysis_json_free(json);
    comtrace_process_lifecycle_catalog_destroy(&catalog);
    comtrace_analysis_document_destroy(&document);
    if (!test_image_lifecycle_adapter()) {
        fputs("Image lifecycle adapter test failed.\n", stderr);
        return 1;
    }
    if (!test_registry_catalog_adapter()) {
        fputs("Registry catalog adapter test failed\\n", stderr);
        return 1;
    }
    if (!test_lifetime_analysis_adapter()) {
        fputs("COM lifetime adapter test failed\\n", stderr);
        return 1;
    }
    if (!test_dde_timeline_adapter()) {
        fputs("DDE timeline adapter test failed\\n", stderr);
        return 1;
    }
    if (!test_rpc_and_ole_timeline_adapters()) {
        fputs("RPC/OLE timeline adapter test failed\\n", stderr);
        return 1;
    }
    if (!test_com_timeline_adapter()) {
        fputs("COM timeline adapter test failed\\n", stderr);
        return 1;
    }
    if (!test_trace_comparison_adapter()) {
        fputs("Trace comparison adapter test failed\n", stderr);
        return 1;
    }
    if (!test_relationship_graph_adapter()) {
        fputs("Relationship graph adapter test failed\\n", stderr);
        return 1;
    }
    if (!test_rpc_endpoint_catalog_adapter()) {
        fputs("RPC endpoint catalog adapter test failed\\n", stderr);
        return 1;
    }
    if (!test_raw_event_record_adapter()) {
        fputs("Raw event record adapter test failed\\n", stderr);
        return 1;
    }
    puts("Analysis adapter tests passed");
    return 0;
}
