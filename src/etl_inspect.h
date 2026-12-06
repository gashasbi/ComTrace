#ifndef COMTRACE_ETL_INSPECT_H
#define COMTRACE_ETL_INSPECT_H

#include <windows.h>
#include <wchar.h>

typedef enum {
    COMTRACE_PROPERTY_MATCH_EQUALS = 0,
    COMTRACE_PROPERTY_MATCH_CONTAINS,
    COMTRACE_PROPERTY_MATCH_GREATER_THAN,
    COMTRACE_PROPERTY_MATCH_GREATER_OR_EQUAL,
    COMTRACE_PROPERTY_MATCH_LESS_THAN,
    COMTRACE_PROPERTY_MATCH_LESS_OR_EQUAL
} COMTRACE_PROPERTY_MATCH_MODE;

typedef struct {
    BOOL has_provider_id;
    GUID provider_id;
    BOOL has_event_id;
    USHORT event_id;
    BOOL has_process_id;
    ULONG process_id;
    BOOL has_thread_id;
    ULONG thread_id;
    BOOL com_only;
    BOOL ole_only;
    BOOL has_class_id;
    GUID class_id;
    BOOL has_interface_id;
    GUID interface_id;
    BOOL has_object_id;
    ULONGLONG object_id;
    BOOL has_lifetime_object_id;
    ULONGLONG lifetime_object_id;
    BOOL has_activity_id;
    GUID activity_id;
    BOOL has_property_name;
    BOOL has_property_index;
    BOOL property_index_on_struct;
    ULONG property_index_component;
    ULONG property_index;
    BOOL has_property_value;
    COMTRACE_PROPERTY_MATCH_MODE property_match_mode;
    wchar_t property_name[128];
    wchar_t property_value[256];
    ULONG sample_limit;
} COMTRACE_ETL_FILTERS;


int comtrace_inspect_etl(
    const wchar_t *etl_path,
    const wchar_t *limit_text
);

int comtrace_inspect_etl_analysis_json(const wchar_t *etl_path);

int comtrace_inspect_etl_analysis_json_with_pe(
    const wchar_t *etl_path,
    const wchar_t *pe_image_path,
    DWORD process_id,
    ULONGLONG process_generation
);

int comtrace_search_etl(
    const wchar_t *etl_path,
    const COMTRACE_ETL_FILTERS *filters
);

#endif