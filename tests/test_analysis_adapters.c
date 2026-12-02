#include "analysis_adapters.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source = { "etl-source", "etl", "capture.etl" };
    COMTRACE_PROCESS_LIFECYCLE_CATALOG catalog;
    COMTRACE_PROCESS_EVENT event;
    COMTRACE_ANALYSIS_STATUS status;
    const COMTRACE_ANALYSIS_ENTITY *entity;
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

    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL ||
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
    puts("Process lifecycle adapter test passed");
    return 0;
}
