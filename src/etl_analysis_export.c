#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntrace.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "etl_inspect_internal.h"
#include "analysis_adapters.h"
#include "comtrace_analysis.h"
#include "pe_inspect.h"

char *comtrace_etl_path_to_utf8(const wchar_t *path)
{
    int required;
    char *value;

    if (path == NULL) return NULL;
    required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, NULL, 0, NULL, NULL);
    if (required <= 0) return NULL;
    value = (char *)malloc((size_t)required);
    if (value == NULL) return NULL;
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, value, required, NULL, NULL) != required) {
        free(value);
        return NULL;
    }
    return value;
}

static int format_etl_header_value(char *buffer, size_t capacity, ULONGLONG value)
{
    int count = snprintf(buffer, capacity, "%llu", (unsigned long long)value);
    return count >= 0 && (size_t)count < capacity;
}

static int format_etl_header_signed_value(char *buffer, size_t capacity, LONGLONG value)
{
    int count = snprintf(buffer, capacity, "%lld", (long long)value);
    return count >= 0 && (size_t)count < capacity;
}

COMTRACE_ANALYSIS_STATUS comtrace_etl_set_source_details(
    ETL_INSPECT_CONTEXT *context,
    const TRACE_LOGFILE_HEADER *header
)
{
    static const char *const keys[] = {
        "trace_clock_type", "trace_clock_domain", "timestamp_frequency_hz",
        "pointer_size_bytes", "processor_count", "buffer_size_bytes",
        "buffers_written", "events_lost", "buffers_lost",
        "start_time_filetime_100ns", "end_time_filetime_100ns",
        "timer_resolution_100ns", "log_file_mode", "maximum_file_size_mb"
    };
    char values[sizeof(keys) / sizeof(keys[0])][40];
    COMTRACE_ANALYSIS_PROPERTY_INPUT metadata[sizeof(keys) / sizeof(keys[0])];
    COMTRACE_ANALYSIS_SOURCE_DETAILS details;
    size_t index;

    if (context == NULL || header == NULL ||
        !context->analysis_document_initialized ||
        context->trace_clock_domain == NULL) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    memset(values, 0, sizeof(values));
    if (!format_etl_header_value(values[0], sizeof(values[0]), header->ReservedFlags) ||
        strcpy_s(values[1], sizeof(values[1]), context->trace_clock_domain) != 0) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    if (context->trace_frequency != 0ULL) {
        if (!format_etl_header_value(values[2], sizeof(values[2]), context->trace_frequency)) {
            return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
    } else if (strcpy_s(values[2], sizeof(values[2]), "unknown") != 0) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    if (!format_etl_header_value(values[3], sizeof(values[3]), header->PointerSize) ||
        !format_etl_header_value(values[4], sizeof(values[4]), header->NumberOfProcessors) ||
        !format_etl_header_value(values[5], sizeof(values[5]), header->BufferSize) ||
        !format_etl_header_value(values[6], sizeof(values[6]), header->BuffersWritten) ||
        !format_etl_header_value(values[7], sizeof(values[7]), header->EventsLost) ||
        !format_etl_header_value(values[8], sizeof(values[8]), header->BuffersLost) ||
        !format_etl_header_signed_value(values[9], sizeof(values[9]), header->StartTime.QuadPart) ||
        !format_etl_header_signed_value(values[10], sizeof(values[10]), header->EndTime.QuadPart) ||
        !format_etl_header_value(values[11], sizeof(values[11]), header->TimerResolution) ||
        !format_etl_header_value(values[12], sizeof(values[12]), header->LogFileMode) ||
        !format_etl_header_value(values[13], sizeof(values[13]), header->MaximumFileSize)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }
    for (index = 0U; index < sizeof(keys) / sizeof(keys[0]); ++index) {
        metadata[index].key = keys[index];
        metadata[index].value = values[index];
    }
    memset(&details, 0, sizeof(details));
    details.metadata = metadata;
    details.metadata_count = sizeof(metadata) / sizeof(metadata[0]);
    return comtrace_analysis_document_set_source_details(
        &context->analysis_document, "etl-source", &details);
}

static COMTRACE_ANALYSIS_STATUS add_pe_image_analysis(
    ETL_INSPECT_CONTEXT *context,
    const wchar_t *pe_image_path,
    DWORD process_id,
    ULONGLONG process_generation)
{
    DWORD required_path_chars;
    DWORD written_path_chars;
    wchar_t *full_path = NULL;
    char *path_utf8 = NULL;
    COMTRACE_PE_IMAGE image;
    COMTRACE_PE_STATUS pe_status;
    COMTRACE_ANALYSIS_SOURCE_INPUT source;
    COMTRACE_ANALYSIS_SOURCE_DETAILS source_details;
    COMTRACE_ANALYSIS_STATUS status;

    if (context == NULL || pe_image_path == NULL || pe_image_path[0] == L'\0' ||
        process_id == 0U || process_generation == 0ULL ||
        !context->analysis_document_initialized) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    required_path_chars = GetFullPathNameW(pe_image_path, 0U, NULL, NULL);
    if (required_path_chars == 0U ||
        (size_t)required_path_chars > SIZE_MAX / sizeof(*full_path)) {
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    full_path = (wchar_t *)malloc((size_t)required_path_chars * sizeof(*full_path));
    if (full_path == NULL) return COMTRACE_ANALYSIS_ALLOCATION_FAILED;

    written_path_chars = GetFullPathNameW(
        pe_image_path, required_path_chars, full_path, NULL);
    if (written_path_chars == 0U || written_path_chars >= required_path_chars) {
        free(full_path);
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    path_utf8 = comtrace_etl_path_to_utf8(full_path);
    if (path_utf8 == NULL) {
        free(full_path);
        return COMTRACE_ANALYSIS_ALLOCATION_FAILED;
    }

    ZeroMemory(&image, sizeof(image));
    pe_status = comtrace_pe_inspect_file(full_path, &image);
    if (pe_status != COMTRACE_PE_SUCCESS) {
        fwprintf(stderr, L"PE inspection failed for %ls (status=%u).\n",
            full_path, (unsigned int)pe_status);
        comtrace_pe_image_destroy(&image);
        free(path_utf8);
        free(full_path);
        return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    }

    source.source_id = "pe-source";
    source.kind = "pe";
    source.locator = path_utf8;
    status = comtrace_analysis_document_add_source(
        &context->analysis_document, &source);

    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        memset(&source_details, 0, sizeof(source_details));
        source_details.architecture = image.architecture;
        status = comtrace_analysis_document_set_source_details(
            &context->analysis_document, source.source_id, &source_details);
    }

    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_add_pe_image(
            &context->analysis_document, &image, path_utf8, source.source_id);
    }

    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        status = comtrace_analysis_link_pe_imports_to_runtime_modules(
            &context->analysis_document, source.source_id, "etl-source",
            process_id, process_generation);
        if (status == COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE) {
            fwprintf(stderr,
                L"PE import correlation requires the selected process generation and the exact executable path to be observed in the ETL trace.\n");
        }
    }

    comtrace_pe_image_destroy(&image);
    free(path_utf8);
    free(full_path);
    return status;
}

static COMTRACE_ANALYSIS_STATUS build_etl_analysis_document(
    ETL_INSPECT_CONTEXT *context,
    const wchar_t *pe_image_path,
    DWORD process_id,
    ULONGLONG process_generation)
{
    COMTRACE_ANALYSIS_STATUS status;

    status = comtrace_analysis_add_process_lifecycle(
        &context->analysis_document, &context->process_lifecycle, "etl-source");
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_image_lifecycle(
            &context->analysis_document, &context->image_lifecycle, &context->process_lifecycle);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_lifetime_analysis(
            &context->analysis_document, &context->lifetime_analysis, "etl-source", context->trace_clock_domain);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_rpc_endpoint_catalog(
            &context->analysis_document, &context->rpc_endpoint_catalog,
            "etl-source", context->trace_frequency, context->trace_clock_domain);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_com_timeline(
            &context->analysis_document, &context->timeline, "etl-source", context->trace_clock_domain);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_ole_timeline(
            &context->analysis_document, &context->ole_timeline, "etl-source", context->trace_clock_domain);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_rpc_timeline(
            &context->analysis_document, &context->rpc_timeline, "etl-source", context->trace_clock_domain);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_dde_timeline(
            &context->analysis_document, &context->dde_timeline, "etl-source", context->trace_clock_domain);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_add_relationship_graph(
            &context->analysis_document, &context->relationship_graph, "etl-source");
    if (status == COMTRACE_ANALYSIS_SUCCESS && pe_image_path != NULL)
        status = add_pe_image_analysis(
            context, pe_image_path, process_id, process_generation);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_validate(&context->analysis_document);
    return status;
}

int comtrace_etl_write_analysis_json(
    ETL_INSPECT_CONTEXT *context,
    const wchar_t *pe_image_path,
    DWORD process_id,
    ULONGLONG process_generation)
{
    COMTRACE_ANALYSIS_STATUS status;
    char *json = NULL;
    size_t json_length = 0U;

    status = build_etl_analysis_document(
        context, pe_image_path, process_id, process_generation);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_to_json(
            &context->analysis_document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS) {
        fwprintf(stderr, L"Could not create ETL analysis document (status=%u).\n",
            (unsigned int)status);
        comtrace_analysis_json_free(json);
        return EXIT_FAILURE;
    }
    if (fwrite(json, 1U, json_length, stdout) != json_length || fputc('\n', stdout) == EOF) {
        fwprintf(stderr, L"Failed to write ETL analysis JSON.\n");
        comtrace_analysis_json_free(json);
        return EXIT_FAILURE;
    }
    comtrace_analysis_json_free(json);
    return EXIT_SUCCESS;
}

