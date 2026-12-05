#include <comtrace_analysis.h>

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

    result = 0;

cleanup:
    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&parsed);
    comtrace_analysis_document_destroy(&document);
    if (result == 0)
        puts("Installed ComTrace public API: PASS");
    return result;
}
