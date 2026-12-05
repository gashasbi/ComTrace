#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "etl_inspect_internal.h"
#include "etl_decoder.h"
#include "com_event.h"
#include "ole_event.h"
#include "com_identity.h"
#include "com_lifetime_analysis.h"

void comtrace_etl_print_guid(const GUID *guid)
{
    wprintf(
        L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        (unsigned long)guid->Data1,
        (unsigned int)guid->Data2,
        (unsigned int)guid->Data3,
        (unsigned int)guid->Data4[0],
        (unsigned int)guid->Data4[1],
        (unsigned int)guid->Data4[2],
        (unsigned int)guid->Data4[3],
        (unsigned int)guid->Data4[4],
        (unsigned int)guid->Data4[5],
        (unsigned int)guid->Data4[6],
        (unsigned int)guid->Data4[7]
    );
}

BOOL comtrace_etl_get_tracelogging_event_name(
    const EVENT_RECORD *event_record,
    wchar_t *event_name,
    size_t event_name_capacity
)
{
    COMTRACE_ETL_EVENT_INFO decoded_info;
    COMTRACE_ETL_EVENT_INFO_STATUS info_status;
    TRACE_EVENT_INFO *event_info;
    ULONG name_offset;
    ULONG remaining;
    ULONG name_length = 0U;
    const wchar_t *name;
    BOOL result = FALSE;

    if (event_record == NULL ||
        event_name == NULL ||
        event_name_capacity < 2U) {
        return FALSE;
    }

    event_name[0] = L'\0';
    ZeroMemory(&decoded_info, sizeof(decoded_info));
    info_status = comtrace_etl_event_info_open(event_record, &decoded_info);
    if (info_status != COMTRACE_ETL_EVENT_INFO_SUCCESS) {
        return FALSE;
    }

    event_info = decoded_info.info;
    name_offset = event_info->EventNameOffset;
    if (event_info->DecodingSource == DecodingSourceTlg &&
        name_offset != 0U &&
        name_offset < decoded_info.size &&
        (name_offset % (ULONG)sizeof(wchar_t)) == 0U) {
        name = (const wchar_t *)(decoded_info.buffer + name_offset);
        remaining = (decoded_info.size - name_offset) / (ULONG)sizeof(wchar_t);

        while (name_length < remaining && name[name_length] != L'\0') {
            ++name_length;
        }

        if (name_length != 0U &&
            name_length < remaining &&
            (size_t)name_length < event_name_capacity &&
            wcsncpy_s(event_name, event_name_capacity, name, name_length) == 0) {
            result = TRUE;
        }
    }

    comtrace_etl_event_info_close(&decoded_info);
    return result;
}

void comtrace_etl_print_com_lifetime_event_classification(
    const EVENT_RECORD *event_record
)
{
    wchar_t trace_event_name[128];
    const wchar_t *event_name = NULL;
    ULONGLONG object_instance_id = 0ULL;
    ULONG initial_reference_count = 0U;
    ULONG reference_count = 0U;
    GUID value;

    if (event_record == NULL ||
        !comtrace_etl_get_tracelogging_event_name(
            event_record,
            trace_event_name,
            _countof(trace_event_name)
        ) ||
        !comtrace_classify_com_lifetime_event(
            &event_record->EventHeader.ProviderId,
            trace_event_name,
            &event_name
        )) {
        return;
    }

    wprintf(L"  com_lifetime_event=%ls\n", event_name);

    if (comtrace_extract_guid_property(
            event_record,
            L"InstrumentationId",
            &value
        ) == COMTRACE_IDENTITY_SUCCESS) {
        GUID empty_instrumentation_id = {0};
        if (memcmp(&value, &empty_instrumentation_id, sizeof(GUID)) != 0) {
            wprintf(L"  com_lifetime_instrumentation_id=");
            comtrace_etl_print_guid(&value);
            wprintf(L"\n");
        }
    }

    if (comtrace_extract_uint64_property(
            event_record,
            L"ObjectInstanceId",
            &object_instance_id
        ) == COMTRACE_IDENTITY_SUCCESS) {
        wprintf(L"  com_lifetime_object_instance_id=%llu\n",
            (unsigned long long)object_instance_id);
    }

    if (comtrace_extract_guid_property(
            event_record,
            L"ClassId",
            &value
        ) == COMTRACE_IDENTITY_SUCCESS) {
        wprintf(L"  com_lifetime_clsid=");
        comtrace_etl_print_guid(&value);
        wprintf(L"\n");
    }

    if (comtrace_extract_guid_property(
            event_record,
            L"InterfaceId",
            &value
        ) == COMTRACE_IDENTITY_SUCCESS) {
        wprintf(L"  com_lifetime_iid=");
        comtrace_etl_print_guid(&value);
        wprintf(L"\n");
    }

    if (comtrace_extract_uint32_property(
            event_record,
            L"InitialReferenceCount",
            &initial_reference_count
        ) == COMTRACE_IDENTITY_SUCCESS) {
        wprintf(L"  com_lifetime_initial_reference_count=%lu\n",
            (unsigned long)initial_reference_count);
    }

    if (comtrace_extract_uint32_property(
            event_record,
            L"ReferenceCountResult",
            &reference_count
        ) == COMTRACE_IDENTITY_SUCCESS) {
        wprintf(L"  com_lifetime_reference_count_result=%lu\n",
            (unsigned long)reference_count);
    }

    if (comtrace_extract_uint64_property(
            event_record,
            L"NativeObjectId",
            &object_instance_id
        ) == COMTRACE_IDENTITY_SUCCESS) {
        wprintf(L"  com_lifetime_native_object_id=0x%llx\n",
            (unsigned long long)object_instance_id);
    }

    if (comtrace_extract_guid_property(
            event_record,
            L"Ipid",
            &value
        ) == COMTRACE_IDENTITY_SUCCESS) {
        GUID empty_ipid = {0};
        if (memcmp(&value, &empty_ipid, sizeof(GUID)) != 0) {
            wprintf(L"  com_lifetime_ipid=");
            comtrace_etl_print_guid(&value);
            wprintf(L"\n");
        }
    }
}

BOOL comtrace_etl_is_com_lifetime_event_record(
    const EVENT_RECORD *event_record
)
{
    wchar_t trace_event_name[128];
    const wchar_t *event_name = NULL;

    return event_record != NULL &&
        comtrace_etl_get_tracelogging_event_name(
            event_record,
            trace_event_name,
            _countof(trace_event_name)
        ) &&
        comtrace_classify_com_lifetime_event(
            &event_record->EventHeader.ProviderId,
            trace_event_name,
            &event_name
        );
}

void comtrace_etl_print_ole_event_classification(const EVENT_RECORD *event_record)
{
    const wchar_t *operation = NULL;
    const wchar_t *phase = NULL;

    if (event_record == NULL) {
        return;
    }

    if (comtrace_classify_ole_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &operation,
            &phase)) {
        wprintf(L"  ole_event=%ls phase=%ls\n", operation, phase);
    }
}
static void print_com_process_image_path(
    const wchar_t *label,
    DWORD process_id
)
{
    wchar_t path[1024];

    if (comtrace_get_process_image_path(
            process_id,
            path,
            (DWORD)_countof(path)
        )) {
        wprintf(L"  %ls=%ls\n", label, path);
    }
}

void comtrace_etl_print_com_event_classification(const EVENT_RECORD *event_record)
{
    const wchar_t *operation = NULL;
    const wchar_t *phase = NULL;

    if (event_record == NULL) {
        return;
    }

    if (comtrace_classify_com_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &operation,
            &phase)) {
        GUID value;
        ULONG peer_value;
        COMTRACE_COM_OBJECT_IDENTITY object_identity;
        COMTRACE_IDENTITY_STATUS identity_status;

        wprintf(L"  com_event=%ls phase=%ls\n", operation, phase);

        print_com_process_image_path(
            L"com_process_image",
            event_record->EventHeader.ProcessId
        );

        if (comtrace_extract_com_object_identity(
                event_record,
                &object_identity
            ) == COMTRACE_IDENTITY_SUCCESS) {
            if (object_identity.has_ipid) {
                wprintf(L"  com_ipid=");
                comtrace_etl_print_guid(&object_identity.ipid);
                wprintf(L"\n");
            }
            if (object_identity.has_oid) {
                wprintf(L"  com_oid=0x%llx\n", (unsigned long long)object_identity.oid);
            }
            if (object_identity.has_call_trace_id) {
                wprintf(L"  com_call_trace_id=0x%llx\n", (unsigned long long)object_identity.call_trace_id);
            }
        }

        identity_status = comtrace_extract_guid_property(
            event_record,
            L"ClassId",
            &value
        );
        if (identity_status == COMTRACE_IDENTITY_PROPERTY_NOT_FOUND) {
            identity_status = comtrace_extract_guid_property(
                event_record,
                L"CLSID",
                &value
            );
        }
        if (identity_status == COMTRACE_IDENTITY_SUCCESS) {
            wprintf(L"  com_clsid=");
            comtrace_etl_print_guid(&value);
            wprintf(L"\n");
        }

        if (comtrace_extract_guid_property(
                event_record,
                L"TargetInterface",
                &value
            ) == COMTRACE_IDENTITY_SUCCESS) {
            wprintf(L"  com_iid=");
            comtrace_etl_print_guid(&value);
            wprintf(L"\n");
        }

        identity_status = comtrace_extract_uint32_property(
            event_record,
            L"TargetProcessId",
            &peer_value
        );
        if (identity_status == COMTRACE_IDENTITY_SUCCESS) {
            wprintf(L"  com_target_pid=%lu\n", (unsigned long)peer_value);
            print_com_process_image_path(
                L"com_target_process_image",
                peer_value
            );
        }

        identity_status = comtrace_extract_uint32_property(
            event_record,
            L"TargetThreadId",
            &peer_value
        );
        if (identity_status == COMTRACE_IDENTITY_SUCCESS) {
            wprintf(L"  com_target_tid=%lu\n", (unsigned long)peer_value);
        }

        identity_status = comtrace_extract_uint32_property(
            event_record,
            L"SourceProcessId",
            &peer_value
        );
        if (identity_status == COMTRACE_IDENTITY_SUCCESS) {
            wprintf(L"  com_source_pid=%lu\n", (unsigned long)peer_value);
            print_com_process_image_path(
                L"com_source_process_image",
                peer_value
            );
        }

        identity_status = comtrace_extract_uint32_property(
            event_record,
            L"SourceThreadId",
            &peer_value
        );
        if (identity_status == COMTRACE_IDENTITY_SUCCESS) {
            wprintf(L"  com_source_tid=%lu\n", (unsigned long)peer_value);
        }

        {
            COMTRACE_ACTIVITY_IDS activity_ids;
            if (comtrace_extract_activity_ids(event_record, &activity_ids) ==
                COMTRACE_IDENTITY_SUCCESS) {
                if (activity_ids.has_activity_id) {
                    wprintf(L"  com_activity_id=");
                    comtrace_etl_print_guid(&activity_ids.activity_id);
                    wprintf(L"\n");
                }
                if (activity_ids.has_related_activity_id) {
                    wprintf(L"  com_related_activity_id=");
                    comtrace_etl_print_guid(&activity_ids.related_activity_id);
                    wprintf(L"\n");
                }
            }
        }
    }
}

void comtrace_etl_print_com_rundown_event_classification(
    const EVENT_RECORD *event_record
)
{
    const wchar_t *event_name = NULL;
    COMTRACE_COM_OBJECT_IDENTITY identity;

    if (event_record == NULL ||
        !comtrace_classify_com_rundown_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &event_name
        )) {
        return;
    }

    wprintf(L"  com_rundown_event=%ls\n", event_name);

    if (comtrace_extract_com_object_identity(event_record, &identity) !=
        COMTRACE_IDENTITY_SUCCESS) {
        return;
    }

    if (identity.has_oid) {
        wprintf(L"  com_rundown_oid=0x%llx\n", (unsigned long long)identity.oid);
    }
    if (identity.has_iid) {
        wprintf(L"  com_rundown_iid=");
        comtrace_etl_print_guid(&identity.iid);
        wprintf(L"\n");
    }
    if (identity.has_ipid) {
        wprintf(L"  com_rundown_ipid=");
        comtrace_etl_print_guid(&identity.ipid);
        wprintf(L"\n");
    }
}

void comtrace_etl_print_com_runtime_event_classification(
    const EVENT_RECORD *event_record
)
{
    const wchar_t *event_name = NULL;
    COMTRACE_COM_OBJECT_IDENTITY identity;

    if (event_record == NULL ||
        !comtrace_classify_com_runtime_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &event_name
        )) {
        return;
    }

    wprintf(L"  com_runtime_event=%ls\n", event_name);

    if (comtrace_extract_com_object_identity(event_record, &identity) !=
        COMTRACE_IDENTITY_SUCCESS) {
        return;
    }

    if (identity.has_iid) {
        wprintf(L"  com_stub_iid=");
        comtrace_etl_print_guid(&identity.iid);
        wprintf(L"\n");
    }
    if (identity.has_ipid) {
        wprintf(L"  com_stub_ipid=");
        comtrace_etl_print_guid(&identity.ipid);
        wprintf(L"\n");
    }
}

void comtrace_etl_print_rpc_event_classification(
    const EVENT_RECORD *event_record
)
{
    const wchar_t *event_name = NULL;
    const wchar_t *phase = NULL;
    GUID interface_id;

    if (event_record == NULL ||
        !comtrace_classify_rpc_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &event_name,
            &phase
        )) {
        return;
    }

    wprintf(L"  rpc_event=%ls phase=%ls\n", event_name, phase);

    if (comtrace_extract_guid_property(
            event_record,
            L"InterfaceUuid",
            &interface_id
        ) == COMTRACE_IDENTITY_SUCCESS) {
        wprintf(L"  rpc_interface_uuid=");
        comtrace_etl_print_guid(&interface_id);
        wprintf(L"\n");
    }
}

void comtrace_etl_print_rpcss_event_classification(
    const EVENT_RECORD *event_record
)
{
    const wchar_t *event_name = NULL;
    GUID interface_id;
    GUID object_id;

    if (event_record == NULL ||
        !comtrace_classify_rpcss_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &event_name
        )) {
        return;
    }

    wprintf(L"  rpcss_event=%ls\n", event_name);

    if (comtrace_extract_guid_property(
            event_record,
            L"InterfaceUUID",
            &interface_id
        ) == COMTRACE_IDENTITY_SUCCESS) {
        wprintf(L"  rpcss_interface_uuid=");
        comtrace_etl_print_guid(&interface_id);
        wprintf(L"\n");
    }

    if (comtrace_extract_guid_property(
            event_record,
            L"ObjectUUID",
            &object_id
        ) == COMTRACE_IDENTITY_SUCCESS) {
        wprintf(L"  rpcss_object_uuid=");
        comtrace_etl_print_guid(&object_id);
        wprintf(L"\n");
    }
}

