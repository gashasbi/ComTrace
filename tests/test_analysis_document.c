#include "comtrace_analysis.h"

#include <stdio.h>
#include <string.h>

static int test_valid_document(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "source-1", "ctra", "trace.ctra" };
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT source_reference = { "source-1" };
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence = {
        "evidence-1", "raw_observation", &source_reference, 1U
    };
    const char *entity_evidence[] = { "evidence-1" };
    COMTRACE_ANALYSIS_ENTITY_INPUT entity = {
        "process-1", "process", entity_evidence, 1U
    };
    COMTRACE_ANALYSIS_ENTITY_INPUT target_entity = {
        "process-2", "process", entity_evidence, 1U
    };
    const char *relationship_evidence[] = { "evidence-1" };
    COMTRACE_ANALYSIS_RELATIONSHIP_INPUT relationship = {
        "relationship-1", "process-1", "process-2", "process_calls_process",
        "observed", "high", relationship_evidence, 1U
    };
    COMTRACE_ANALYSIS_STATUS status;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_set_metadata(&document, "document-1", 123456789LL, "system_time");
    if (status != COMTRACE_ANALYSIS_SUCCESS) { comtrace_analysis_document_destroy(&document); return 0; }
    status = comtrace_analysis_document_add_source(&document, &source);
    if (status != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    status = comtrace_analysis_document_add_evidence(&document, &evidence);
    if (status != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    status = comtrace_analysis_document_add_entity(&document, &entity);
    if (status != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    status = comtrace_analysis_document_add_entity(&document, &target_entity);
    if (status != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    status = comtrace_analysis_document_add_relationship(&document, &relationship);
    if (status != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }

    status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        char *json = NULL;
        size_t json_length = 0U;
        status = comtrace_analysis_document_to_json(&document, &json, &json_length);
        if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
            strstr(json, "\"schema_id\":\"comtrace.analysis\"") == NULL ||
            strstr(json, "document-1") == NULL || strstr(json, "process-1") == NULL) {
            comtrace_analysis_json_free(json);
            comtrace_analysis_document_destroy(&document);
            return 0;
        }
        comtrace_analysis_json_free(json);
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS &&
        strcmp(document.sources[0].locator, "trace.ctra") == 0 &&
        strcmp(document.entities[0].evidence_ids[0], "evidence-1") == 0) {
        comtrace_analysis_document_destroy(&document);
        return 1;
    }

    comtrace_analysis_document_destroy(&document);
    return 0;
}

static int test_unresolved_source_reference(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT source_reference = { "missing-source" };
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence = {
        "evidence-1", "raw_observation", &source_reference, 1U
    };
    COMTRACE_ANALYSIS_STATUS status;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_add_evidence(&document, &evidence);
    if (status != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    status = comtrace_analysis_document_validate(&document);
    comtrace_analysis_document_destroy(&document);
    return status == COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE;
}

static int test_duplicate_ids(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT first = { "same", "ctra", NULL };
    COMTRACE_ANALYSIS_SOURCE_INPUT second = { "same", "etl", NULL };
    COMTRACE_ANALYSIS_STATUS status;

    comtrace_analysis_document_init(&document);
    if (comtrace_analysis_document_add_source(&document, &first) != COMTRACE_ANALYSIS_SUCCESS ||
        comtrace_analysis_document_add_source(&document, &second) != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    status = comtrace_analysis_document_validate(&document);
    comtrace_analysis_document_destroy(&document);
    return status == COMTRACE_ANALYSIS_DUPLICATE_ID;
}


static int test_schema_enum_validation(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "source-1", "invalid_kind", NULL };
    COMTRACE_ANALYSIS_STATUS status;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_add_source(&document, &source);
    if (status != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    status = comtrace_analysis_document_validate(&document);
    comtrace_analysis_document_destroy(&document);
    return status == COMTRACE_ANALYSIS_INVALID_ARGUMENT;
}

static int test_serializer_preserves_validation_status(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT first = { "duplicate", "ctra", NULL };
    COMTRACE_ANALYSIS_SOURCE_INPUT second = { "duplicate", "etl", NULL };
    char marker;
    char *json = &marker;
    size_t length = 42U;
    COMTRACE_ANALYSIS_STATUS status;

    comtrace_analysis_document_init(&document);
    if (comtrace_analysis_document_set_metadata(
            &document, "document-duplicate", 1LL, "unknown") != COMTRACE_ANALYSIS_SUCCESS ||
        comtrace_analysis_document_add_source(&document, &first) != COMTRACE_ANALYSIS_SUCCESS ||
        comtrace_analysis_document_add_source(&document, &second) != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    status = comtrace_analysis_document_to_json(&document, &json, &length);
    comtrace_analysis_document_destroy(&document);
    return status == COMTRACE_ANALYSIS_DUPLICATE_ID && json == NULL && length == 0U;
}

static int test_timestamp_frequency(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    char *json = NULL;
    size_t length = 0U;
    COMTRACE_ANALYSIS_STATUS status;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_set_metadata_ex(
        &document, "document-qpc", 1234LL, "etw_qpc", 10000000LL);
    if (status != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    status = comtrace_analysis_document_to_json(&document, &json, &length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
        strstr(json, "\"frequency\":10000000") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_set_metadata_ex(
        &document, "document-system-time", 1234LL, "system_time", 10000000LL);
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_to_json(&document, &json, &length);
    }
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
        strstr(json, "\"frequency\":10000000") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    json = NULL;
    length = 0U;
    comtrace_analysis_document_destroy(&document);

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_set_metadata(
        &document, "document-cpu-cycle", 1234LL, "etw_cpu_cycle");
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_to_json(&document, &json, &length);
    }
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
        strstr(json, "\"clock_domain\":\"etw_cpu_cycle\"") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return 1;
}

static int test_source_details(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "source-details", "pe", "sample.exe" };
    COMTRACE_ANALYSIS_SOURCE_DETAILS details = { "sha256", "abcdef", "x64" };
    char *json = NULL;
    size_t length = 0U;
    COMTRACE_ANALYSIS_STATUS status;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_set_source_details(
            &document, "source-details", &details);
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_set_metadata(
            &document, "document-source-details", 1LL, "system_time");
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_to_json(&document, &json, &length);
    }
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
        strstr(json, "\"content_hash\":{\"algorithm\":\"sha256\",\"value\":\"abcdef\"}") == NULL ||
        strstr(json, "\"architecture\":\"x64\"") == NULL) {
        fprintf(stderr, "source details diagnostic: status=%d json=%s\\n", (int)status, json == NULL ? "(null)" : json);
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return 1;
}

static int test_source_reference_details(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "source-ref", "etl", "trace.etl" };
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT source_reference = { "source-ref" };
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence = {
        "evidence-ref", "raw_observation", &source_reference, 1U
    };
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT details = {
        1, 42ULL, 1, 4096ULL, 1, 128ULL,
        "84958368-7DA7-49A0-B33D-07FABB879626", 1, 17U, 1, 2U, "Event.Header.ProcessId"
    };
    char *json = NULL;
    size_t length = 0U;
    COMTRACE_ANALYSIS_STATUS status;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_add_evidence_ex(&document, &evidence, &details);
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_set_metadata(&document, "document-ref", 1LL, "system_time");
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_to_json(&document, &json, &length);
    }
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
        strstr(json, "\"record_index\":42") == NULL ||
        strstr(json, "\"byte_offset\":4096") == NULL ||
        strstr(json, "\"byte_length\":128") == NULL ||
        strstr(json, "\"provider_id\":\"84958368-7DA7-49A0-B33D-07FABB879626\"") == NULL ||
        strstr(json, "\"event_id\":17") == NULL ||
        strstr(json, "\"event_version\":2") == NULL ||
        strstr(json, "Event.Header.ProcessId") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return 1;
}

static int test_evidence_details(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "source-evidence", "etl", "trace.etl" };
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT source_reference = { "source-evidence" };
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence = {
        "evidence-details", "decoded_field", &source_reference, 1U
    };
    COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT details = {
        "ProcessId=4242", "ComTrace.TdhDecoder", "1.2.0", "Decoded from ETW event payload"
    };
    char *json = NULL;
    size_t length = 0U;
    COMTRACE_ANALYSIS_STATUS status;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_add_evidence_full(&document, &evidence, NULL, &details);
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_set_metadata(&document, "document-evidence", 1LL, "system_time");
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_to_json(&document, &json, &length);
    }
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
        strstr(json, "\"observed_value\":\"ProcessId=4242\"") == NULL ||
        strstr(json, "\"decoder\":{\"name\":\"ComTrace.TdhDecoder\",\"version\":\"1.2.0\"}") == NULL ||
        strstr(json, "\"notes\":\"Decoded from ETW event payload\"") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return 1;
}

static int test_entity_identity_and_attributes(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_ENTITY_INPUT entity = { "process-4242", "process", NULL, 0U };
    COMTRACE_ANALYSIS_PROPERTY_INPUT identity[] = {
        { "pid", "4242" }, { "creation_time", "987654321" }
    };
    COMTRACE_ANALYSIS_PROPERTY_INPUT attributes[] = {
        { "image_path", "C:\\Windows\\System32\\example.exe" },
        { "session_id", "1" }
    };
    char *json = NULL;
    size_t length = 0U;
    COMTRACE_ANALYSIS_STATUS status;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_add_entity_full(
        &document, &entity, identity, 2U, attributes, 2U);
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_set_metadata(
            &document, "document-entity-properties", 1LL, "system_time");
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_document_to_json(&document, &json, &length);
    }
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
        strstr(json, "\"identity\":{\"pid\":\"4242\",\"creation_time\":\"987654321\"}") == NULL ||
        strstr(json, "\"attributes\":{\"image_path\":\"C:\\\\Windows\\\\System32\\\\example.exe\",\"session_id\":\"1\"}") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return 1;
}


static int test_source_and_relationship_metadata(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "source-metadata", "etl", "trace.etl" };
    COMTRACE_ANALYSIS_PROPERTY_INPUT source_metadata[] = {
        { "machine", "HOST-A" }, { "session", "42" }
    };
    COMTRACE_ANALYSIS_SOURCE_DETAILS source_details = {
        NULL, NULL, "x64", source_metadata, 2U
    };
    COMTRACE_ANALYSIS_ENTITY_INPUT entity_a = { "process-a", "process", NULL, 0U };
    COMTRACE_ANALYSIS_ENTITY_INPUT entity_b = { "process-b", "process", NULL, 0U };
    const char *evidence_ids[] = { "evidence-a" };
    COMTRACE_ANALYSIS_RELATIONSHIP_INPUT relationship = {
        "relationship-a", "process-a", "process-b", "process_calls_process",
        "observed", "high", evidence_ids, 1U,
        source_metadata, 2U
    };
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT source_reference = { "source-metadata" };
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence = {
        "evidence-a", "raw_observation", &source_reference, 1U
    };
    char *json = NULL;
    size_t length = 0U;
    COMTRACE_ANALYSIS_STATUS status;
    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_set_source_details(&document, "source-metadata", &source_details);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_add_entity(&document, &entity_a);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_add_entity(&document, &entity_b);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_add_evidence(&document, &evidence);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_add_relationship(&document, &relationship);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_set_metadata(&document, "document-metadata", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_to_json(&document, &json, &length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
        strstr(json, "\"metadata\":{\"machine\":\"HOST-A\",\"session\":\"42\"}") == NULL ||
        strstr(json, "\"attributes\":{\"machine\":\"HOST-A\",\"session\":\"42\"}") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return 1;
}


static int test_source_reference_timestamp_and_raw_value(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "source-ref-time", "etl", "trace.etl" };
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT source_reference = { "source-ref-time" };
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence = {
        "evidence-ref-time", "raw_observation", &source_reference, 1U
    };
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT details = { 0 };
    char *json = NULL;
    size_t length = 0U;
    COMTRACE_ANALYSIS_STATUS status;
    details.has_timestamp = 1;
    details.timestamp_value = 123456789LL;
    details.timestamp_clock_domain = "etw_qpc";
    details.has_timestamp_frequency = 1;
    details.timestamp_frequency = 10000000LL;
    details.raw_value = "0x01020304";
    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_add_evidence_ex(&document, &evidence, &details);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_set_metadata(&document, "document-ref-time", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_to_json(&document, &json, &length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
        strstr(json, "\"timestamp\":{\"value\":123456789,\"clock_domain\":\"etw_qpc\",\"frequency\":10000000}") == NULL ||
        strstr(json, "\"raw_value\":\"0x01020304\"") == NULL) {
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return 1;
}


static int test_validate_metadata_and_provenance(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "source-validate", "etl", "trace.etl" };
    COMTRACE_ANALYSIS_PROPERTY_INPUT property = { "machine", "HOST-A" };
    COMTRACE_ANALYSIS_SOURCE_DETAILS source_details = { NULL, NULL, NULL, &property, 1U };
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT source_reference = { "source-validate" };
    COMTRACE_ANALYSIS_EVIDENCE_INPUT evidence = {
        "evidence-validate", "raw_observation", &source_reference, 1U
    };
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT reference_details = { 0 };
    COMTRACE_ANALYSIS_STATUS status;
    char *original_key;
    char *original_clock_domain;
    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_set_metadata(&document, "document-validate", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_add_source(&document, &source);
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_set_source_details(&document, "source-validate", &source_details);
    reference_details.has_timestamp = 1;
    reference_details.timestamp_value = 10LL;
    reference_details.timestamp_clock_domain = "etw_qpc";
    if (status == COMTRACE_ANALYSIS_SUCCESS) status =
        comtrace_analysis_document_add_evidence_ex(&document, &evidence, &reference_details);
    if (status != COMTRACE_ANALYSIS_SUCCESS ||
        comtrace_analysis_document_validate(&document) != COMTRACE_ANALYSIS_SUCCESS) {
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    original_key = document.sources[0].metadata[0].key;
    original_clock_domain = document.evidence[0].source_references[0].timestamp_clock_domain;
    document.sources[0].metadata[0].key = "";
    if (comtrace_analysis_document_validate(&document) != COMTRACE_ANALYSIS_INVALID_ARGUMENT) {
        document.sources[0].metadata[0].key = original_key;
        comtrace_analysis_document_destroy(&document);
        return 0;
    }
    document.sources[0].metadata[0].key = original_key;
    document.evidence[0].source_references[0].timestamp_clock_domain = "invalid";
    status = comtrace_analysis_document_validate(&document);
    document.evidence[0].source_references[0].timestamp_clock_domain = original_clock_domain;
    comtrace_analysis_document_destroy(&document);
    return status == COMTRACE_ANALYSIS_INVALID_ARGUMENT;
}


static int test_json_round_trip(void)
{
    static const char json[] =
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,"
        "\"document_id\":\"roundtrip\",\"created_at\":{\"value\":123,\"clock_domain\":\"system_time\"},"
        "\"sources\":[{\"source_id\":\"source-1\",\"kind\":\"ctra\",\"locator\":\"trace.ctra\","
        "\"metadata\":{\"machine\":\"x64\"}}],"
        "\"entities\":[{\"entity_id\":\"entity-1\",\"type\":\"process\","
        "\"identity\":{\"pid\":\"42\"},\"attributes\":{\"name\":\"sample\"},"
        "\"evidence_ids\":[\"evidence-1\"]}],"
        "\"relationships\":[],"
        "\"evidence\":[{\"evidence_id\":\"evidence-1\",\"kind\":\"raw_observation\","
        "\"source_references\":[{\"source_id\":\"source-1\",\"record_index\":7,"
        "\"timestamp\":{\"value\":456,\"clock_domain\":\"etw_qpc\",\"frequency\":10000000},"
        "\"raw_value\":\"value\"}],\"observed_value\":\"observed\","
        "\"decoder\":{\"name\":\"test\",\"version\":\"1\"},\"notes\":\"round trip\"}],"
        "\"extensions\":{\"custom\":{\"enabled\":true,\"items\":[1,\"x\"]}}}";
    COMTRACE_ANALYSIS_DOCUMENT document;
    char *serialized = NULL;
    size_t serialized_length = 0U;
    COMTRACE_ANALYSIS_STATUS status;
    int passed = 0;

    comtrace_analysis_document_init(&document);
    status = comtrace_analysis_document_from_json(json, sizeof(json) - 1U, &document);
    if (status == COMTRACE_ANALYSIS_SUCCESS &&
        comtrace_analysis_document_validate(&document) == COMTRACE_ANALYSIS_SUCCESS &&
        document.source_count == 1U && document.entity_count == 1U &&
        document.evidence_count == 1U) {
        status = comtrace_analysis_document_to_json(&document, &serialized, &serialized_length);
        if (status == COMTRACE_ANALYSIS_SUCCESS && serialized_length == sizeof(json) - 1U &&
            strcmp(serialized, json) == 0) passed = 1;
    }
    comtrace_analysis_json_free(serialized);
    comtrace_analysis_document_destroy(&document);
    return passed;
}

static int test_json_rejects_malformed_input(void)
{
    static const char *const invalid[] = {
        "{\"schema_id\":\"comtrace.analysis\",\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,\"document_id\":\"x\",\"created_at\":{\"value\":1,\"clock_domain\":\"system_time\"},\"sources\":[],\"entities\":[],\"relationships\":[],\"evidence\":[]}",
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,\"document_id\":\"bad\\q\",\"created_at\":{\"value\":1,\"clock_domain\":\"system_time\"},\"sources\":[],\"entities\":[],\"relationships\":[],\"evidence\":[]}",
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,\"document_id\":\"x\",\"created_at\":{\"value\":1,\"clock_domain\":\"system_time\"},\"sources\":[],\"entities\":[],\"relationships\":[],\"evidence\":[]} trailing",
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":01,\"document_id\":\"x\",\"created_at\":{\"value\":1,\"clock_domain\":\"system_time\"},\"sources\":[],\"entities\":[],\"relationships\":[],\"evidence\":[]}",
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":\"1\",\"document_id\":\"x\",\"created_at\":{\"value\":1,\"clock_domain\":\"system_time\"},\"sources\":[],\"entities\":[],\"relationships\":[],\"evidence\":[]}",
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,\"document_id\":\"x\",\"extra\":true,\"created_at\":{\"value\":1,\"clock_domain\":\"system_time\"},\"sources\":[],\"entities\":[],\"relationships\":[],\"evidence\":[]}",
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,\"document_id\":\"x\",\"created_at\":{\"value\":1.5,\"clock_domain\":\"system_time\"},\"sources\":[],\"entities\":[],\"relationships\":[],\"evidence\":[]}",
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,\"document_id\":\"x\",\"created_at\":{\"value\":1,\"clock_domain\":\"system_time\"},\"sources\":{},\"entities\":[],\"relationships\":[],\"evidence\":[]}",
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,\"document_id\":\"x\",\"created_at\":{\"value\":1,\"clock_domain\":\"system_time\"},\"sources\":[],\"entities\":[],\"relationships\":[],\"evidence\":[],}",
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,\"document_id\":\"x\",\"created_at\":{\"value\":1,\"clock_domain\":\"system_time\"},\"sources\":[{\"source_id\":\"s\",\"kind\":\"ctra\",\"metadata\":{\"nested\":true}}],\"entities\":[],\"relationships\":[],\"evidence\":[]}",
        "{\"schema_id\":\"comtrace.analysis\",\"schema_version\":1,\"document_id\":\"x\",\"created_at\":{\"value\":1,\"clock_domain\":\"system_time\"},\"sources\":[],\"entities\":[],\"relationships\":[],\"evidence\":[],\"extensions\":[]}"
    };
    size_t index;
    for (index = 0U; index < sizeof(invalid) / sizeof(invalid[0]); ++index) {
        COMTRACE_ANALYSIS_DOCUMENT document;
        COMTRACE_ANALYSIS_STATUS status;
        comtrace_analysis_document_init(&document);
        status = comtrace_analysis_document_from_json(invalid[index], strlen(invalid[index]), &document);
        if (status != COMTRACE_ANALYSIS_INVALID_ARGUMENT || document.has_metadata ||
            document.source_count != 0U || document.entity_count != 0U ||
            document.evidence_count != 0U || document.relationship_count != 0U) {
            comtrace_analysis_document_destroy(&document);
            return 0;
        }
        comtrace_analysis_document_destroy(&document);
    }
    return 1;
}

int main(void)
{
    if (!test_valid_document()) { fputs("test_valid_document failed\\n", stderr); return 1; }
    if (!test_json_round_trip()) { fputs("test_json_round_trip failed\\n", stderr); return 1; }
    if (!test_json_rejects_malformed_input()) { fputs("test_json_rejects_malformed_input failed\\n", stderr); return 1; }
    if (!test_unresolved_source_reference()) { fputs("test_unresolved_source_reference failed\\n", stderr); return 1; }
    if (!test_duplicate_ids()) { fputs("test_duplicate_ids failed\\n", stderr); return 1; }
    if (!test_schema_enum_validation()) { fputs("test_schema_enum_validation failed\\n", stderr); return 1; }
    if (!test_timestamp_frequency()) { fputs("test_timestamp_frequency failed\\n", stderr); return 1; }
    if (!test_entity_identity_and_attributes()) { fputs("test_entity_identity_and_attributes failed\\n", stderr); return 1; }
    if (!test_source_and_relationship_metadata()) { fputs("test_source_and_relationship_metadata failed\\n", stderr); return 1; }
    if (!test_evidence_details()) { fputs("test_evidence_details failed\\n", stderr); return 1; }
    if (!test_source_reference_details()) { fputs("test_source_reference_details failed\\n", stderr); return 1; }
    if (!test_source_reference_timestamp_and_raw_value()) { fputs("test_source_reference_timestamp_and_raw_value failed\\n", stderr); return 1; }
    if (!test_validate_metadata_and_provenance()) { fputs("test_validate_metadata_and_provenance failed\\n", stderr); return 1; }
    if (!test_source_details()) { fputs("test_source_details failed\\n", stderr); return 1; }
    if (!test_serializer_preserves_validation_status()) { fputs("test_serializer_preserves_validation_status failed\\n", stderr); return 1; }
    puts("Analysis document tests passed");
    return 0;
}
