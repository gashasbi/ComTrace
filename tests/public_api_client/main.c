#include <comtrace_analysis.h>
#include <comtrace_lifetime.h>
#include <comtrace_dde.h>

#include <stdio.h>
#include <string.h>

int main(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_DOCUMENT parsed;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = {
        "external-source",
        "ctra",
        "external-client.ctra"
    };
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;
    int result = 1;
    int lifetime_initialized = 0;
    int dde_initialized = 0;
    ULONGLONG lifetime_object_id = 0ULL;
    ULONGLONG dde_conversation_id = 0ULL;
    ULONGLONG dde_transaction_id = 0ULL;
    static const GUID class_id = {
        0x12345678UL, 0x1234U, 0x5678U,
        { 0x90U, 0xABU, 0xCDU, 0xEFU, 0x01U, 0x23U, 0x45U, 0x67U }
    };
    static const GUID interface_id = {
        0x87654321UL, 0x4321U, 0x8765U,
        { 0x10U, 0x32U, 0x54U, 0x76U, 0x98U, 0xBAU, 0xDCU, 0xFEU }
    };

    comtrace_analysis_document_init(&document);
    comtrace_analysis_document_init(&parsed);

    status = comtrace_analysis_document_set_metadata(
        &document,
        "external-client-document",
        1LL,
        "system_time"
    );
    if (status != COMTRACE_ANALYSIS_SUCCESS)
        goto cleanup;

    status = comtrace_analysis_document_add_source(&document, &source);
    if (status != COMTRACE_ANALYSIS_SUCCESS)
        goto cleanup;

    status = comtrace_analysis_document_validate(&document);
    if (status != COMTRACE_ANALYSIS_SUCCESS)
        goto cleanup;

    status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U)
        goto cleanup;

    status = comtrace_analysis_document_from_json(json, json_length, &parsed);
    if (status != COMTRACE_ANALYSIS_SUCCESS)
        goto cleanup;

    status = comtrace_analysis_document_validate(&parsed);
    if (status != COMTRACE_ANALYSIS_SUCCESS ||
        parsed.source_count != 1U ||
        strcmp(parsed.sources[0].source_id, "external-source") != 0 ||
        strcmp(parsed.document_id, "external-client-document") != 0)
        goto cleanup;

    if (comtrace_lifetime_initialize() != ERROR_SUCCESS)
        goto cleanup;
    lifetime_initialized = 1;
    lifetime_object_id = comtrace_lifetime_object_created(
        &class_id, &interface_id, 1U);
    if (lifetime_object_id == 0ULL)
        goto cleanup;
    comtrace_lifetime_add_ref(lifetime_object_id, &interface_id, 2U);
    comtrace_lifetime_release(lifetime_object_id, &interface_id, 1U);
    comtrace_lifetime_bind_native_identity(
        lifetime_object_id, 0x1234ULL, &interface_id, NULL);
    comtrace_lifetime_object_destroyed(lifetime_object_id, &interface_id);

    if (comtrace_dde_initialize() != ERROR_SUCCESS)
        goto cleanup;
    dde_initialized = 1;
    dde_conversation_id = comtrace_dde_conversation_opened(
        1U, TRUE, 1001ULL, L"ComTrace.Service", L"ComTrace.Topic");
    if (dde_conversation_id == 0ULL)
        goto cleanup;
    dde_transaction_id = comtrace_dde_transaction_started(
        dde_conversation_id, 1001ULL, 1002ULL, TRUE, 0x20U,
        1U, 1U, FALSE, L"ComTrace.Item");
    if (dde_transaction_id == 0ULL)
        goto cleanup;
    comtrace_dde_callback_received(
        dde_conversation_id, 1001ULL, 1002ULL, TRUE,
        1U, 1U, L"ComTrace.Item", 16U);
    comtrace_dde_transaction_completed_ex(
        dde_conversation_id, 1001ULL, dde_transaction_id, 1002ULL,
        TRUE, 0x20U, 1U, 1U, L"ComTrace.Item", ERROR_SUCCESS, 16U, TRUE);
    comtrace_dde_conversation_closed(dde_conversation_id, ERROR_SUCCESS);

    result = 0;

cleanup:
    if (dde_initialized)
        comtrace_dde_shutdown();
    if (lifetime_initialized)
        comtrace_lifetime_shutdown();
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&parsed);
    comtrace_analysis_document_destroy(&document);
    if (result == 0)
        puts("Installed ComTrace public API: PASS");
    return result;
}
