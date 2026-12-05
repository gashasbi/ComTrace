#ifndef COMTRACE_COM_IDENTITY_H
#define COMTRACE_COM_IDENTITY_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <stddef.h>
#include <windows.h>
#include <evntcons.h>

typedef enum {
    COMTRACE_IDENTITY_SUCCESS = 0,
    COMTRACE_IDENTITY_INVALID_ARGUMENT,
    COMTRACE_IDENTITY_METADATA_UNAVAILABLE,
    COMTRACE_IDENTITY_PROPERTY_NOT_FOUND,
    COMTRACE_IDENTITY_PROPERTY_UNSUPPORTED,
    COMTRACE_IDENTITY_VALUE_UNAVAILABLE
} COMTRACE_IDENTITY_STATUS;

COMTRACE_IDENTITY_STATUS comtrace_extract_guid_property(
    const EVENT_RECORD *event_record,
    const wchar_t *property_name,
    GUID *value
);

COMTRACE_IDENTITY_STATUS comtrace_extract_uint32_property(
    const EVENT_RECORD *event_record,
    const wchar_t *property_name,
    ULONG *value
);

COMTRACE_IDENTITY_STATUS comtrace_extract_boolean_property(
    const EVENT_RECORD *event_record,
    const wchar_t *property_name,
    BOOL *value
);

COMTRACE_IDENTITY_STATUS comtrace_extract_int32_property(
    const EVENT_RECORD *event_record,
    const wchar_t *property_name,
    LONG *value
);

COMTRACE_IDENTITY_STATUS comtrace_extract_uint64_property(
    const EVENT_RECORD *event_record,
    const wchar_t *property_name,
    ULONGLONG *value
);

COMTRACE_IDENTITY_STATUS comtrace_extract_string_property(
    const EVENT_RECORD *event_record,
    const wchar_t *property_name,
    wchar_t *value,
    size_t value_capacity
);

COMTRACE_IDENTITY_STATUS comtrace_extract_call_trace_id(
    const EVENT_RECORD *event_record,
    ULONGLONG *value
);

typedef struct {
    GUID activity_id;
    GUID related_activity_id;
    BOOL has_activity_id;
    BOOL has_related_activity_id;
} COMTRACE_ACTIVITY_IDS;

typedef struct {
    GUID interface_uuid;
    ULONG procedure_number;
    ULONG status;
    wchar_t protocol[64];
    wchar_t network_address[128];
    wchar_t endpoint[128];
    BOOL has_interface_uuid;
    BOOL has_procedure_number;
    BOOL has_status;
    BOOL has_protocol;
    BOOL has_network_address;
    BOOL has_endpoint;
} COMTRACE_RPC_EVENT_PROPERTIES;

COMTRACE_IDENTITY_STATUS comtrace_extract_rpc_event_properties(
    const EVENT_RECORD *event_record,
    BOOL include_status,
    COMTRACE_RPC_EVENT_PROPERTIES *properties
);


COMTRACE_IDENTITY_STATUS comtrace_extract_activity_ids(
    const EVENT_RECORD *event_record,
    COMTRACE_ACTIVITY_IDS *activity_ids
);

typedef struct {
    GUID clsid;
    GUID iid;
    GUID ipid;
    ULONGLONG oid;
    ULONGLONG call_trace_id;
    ULONG process_id;
    ULONG thread_id;
    ULONG target_process_id;
    ULONG target_thread_id;
    ULONG source_process_id;
    ULONG source_thread_id;
    LONGLONG timestamp;
    BOOL has_timestamp;
    BOOL has_clsid;
    BOOL has_iid;
    BOOL has_ipid;
    BOOL has_oid;
    BOOL has_call_trace_id;
    BOOL has_process_id;
    BOOL has_thread_id;
    BOOL has_target_process_id;
    BOOL has_target_thread_id;
    BOOL has_source_process_id;
    BOOL has_source_thread_id;
} COMTRACE_COM_OBJECT_IDENTITY;

COMTRACE_IDENTITY_STATUS comtrace_extract_com_object_identity(
    const EVENT_RECORD *event_record,
    COMTRACE_COM_OBJECT_IDENTITY *identity
);

BOOL comtrace_get_process_image_path(
    DWORD process_id,
    wchar_t *path,
    DWORD path_capacity
);

#endif
