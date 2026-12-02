#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "image_lifecycle.h"

static const GUID image_provider_id = {
    0x2cb15d1d,
    0x5fc1,
    0x11d2,
    { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x11, 0xf5, 0x18 }
};

static size_t append_pointer(BYTE *buffer, size_t offset, ULONG pointer_size, ULONGLONG value)
{
    if (pointer_size == 4U) {
        DWORD narrowed = (DWORD)value;
        memcpy(buffer + offset, &narrowed, sizeof(narrowed));
        return offset + sizeof(narrowed);
    }
    memcpy(buffer + offset, &value, sizeof(value));
    return offset + sizeof(value);
}

static int make_record(
    EVENT_RECORD *record,
    BYTE *payload,
    size_t payload_capacity,
    ULONG pointer_size,
    USHORT opcode,
    const wchar_t *path)
{
    size_t offset = 0U;
    DWORD fields[4] = { 4242U, 0x1234U, 0x5678U, 0U };
    DWORD reserved[4] = { 0U, 0U, 0U, 0U };
    size_t path_bytes = (wcslen(path) + 1U) * sizeof(wchar_t);

    if ((pointer_size != 4U && pointer_size != 8U) ||
        payload_capacity < (size_t)pointer_size * 3U +
            sizeof(fields) + sizeof(reserved) + path_bytes) {
        return 0;
    }
    offset = append_pointer(payload, offset, pointer_size, 0x7ff00000ULL);
    offset = append_pointer(payload, offset, pointer_size, 0x10000ULL);
    memcpy(payload + offset, fields, sizeof(fields));
    offset += sizeof(fields);
    offset = append_pointer(payload, offset, pointer_size, 0x7ff00000ULL);
    memcpy(payload + offset, reserved, sizeof(reserved));
    offset += sizeof(reserved);
    memcpy(payload + offset, path, path_bytes);
    offset += path_bytes;

    ZeroMemory(record, sizeof(*record));
    record->EventHeader.ProviderId = image_provider_id;
    record->EventHeader.EventDescriptor.Opcode = (UCHAR)opcode;
    record->EventHeader.TimeStamp.QuadPart = 987654321LL;
    record->UserData = payload;
    record->UserDataLength = (USHORT)offset;
    return 1;
}

static int test_classification(void)
{
    EVENT_RECORD record;
    ZeroMemory(&record, sizeof(record));
    record.EventHeader.ProviderId = image_provider_id;
    record.EventHeader.EventDescriptor.Opcode = 10U;
    if (!comtrace_image_lifecycle_is_event(&record)) return 0;
    record.EventHeader.EventDescriptor.Opcode = 2U;
    if (!comtrace_image_lifecycle_is_event(&record)) return 0;
    record.EventHeader.EventDescriptor.Opcode = 3U;
    if (!comtrace_image_lifecycle_is_event(&record)) return 0;
    record.EventHeader.EventDescriptor.Opcode = 4U;
    if (!comtrace_image_lifecycle_is_event(&record)) return 0;
    record.EventHeader.EventDescriptor.Opcode = 1U;
    if (comtrace_image_lifecycle_is_event(&record)) return 0;
    record.EventHeader.EventDescriptor.Opcode = 10U;
    ZeroMemory(&record.EventHeader.ProviderId, sizeof(record.EventHeader.ProviderId));
    return !comtrace_image_lifecycle_is_event(&record);
}

static int test_pointer_width(ULONG pointer_size)
{
    EVENT_RECORD record;
    BYTE payload[512] = { 0 };
    COMTRACE_IMAGE_EVENT event;
    COMTRACE_IMAGE_LIFECYCLE_CATALOG catalog;
    COMTRACE_IMAGE_LIFECYCLE_STATUS status;

    if (!make_record(&record, payload, sizeof(payload), pointer_size, 10U,
            L"C:\\Windows\\System32\\example.dll")) {
        return 0;
    }
    status = comtrace_image_lifecycle_extract(&record, pointer_size, &event);
    if (status != COMTRACE_IMAGE_LIFECYCLE_SUCCESS ||
        event.type != COMTRACE_IMAGE_EVENT_LOAD ||
        event.process_id != 4242U ||
        event.image_base != 0x7ff00000ULL ||
        event.image_size != 0x10000ULL ||
        event.default_base != 0x7ff00000ULL ||
        event.image_checksum != 0x1234U ||
        event.time_date_stamp != 0x5678U ||
        event.timestamp != 987654321LL ||
        wcscmp(event.image_path, L"C:\\Windows\\System32\\example.dll") != 0) {
        comtrace_image_event_destroy(&event);
        return 0;
    }

    event.record_index = 7ULL;
    comtrace_image_lifecycle_catalog_init(&catalog);
    status = comtrace_image_lifecycle_catalog_add(&catalog, &event);
    comtrace_image_event_destroy(&event);
    if (status != COMTRACE_IMAGE_LIFECYCLE_SUCCESS ||
        catalog.count != 1U || catalog.load_events != 1ULL ||
        wcscmp(catalog.items[0].image_path,
            L"C:\\Windows\\System32\\example.dll") != 0) {
        comtrace_image_lifecycle_catalog_destroy(&catalog);
        return 0;
    }
    comtrace_image_lifecycle_catalog_destroy(&catalog);
    return 1;
}

static int test_invalid_metadata(void)
{
    EVENT_RECORD record;
    BYTE payload[512] = { 0 };
    COMTRACE_IMAGE_EVENT event;
    size_t original_length;

    if (!make_record(&record, payload, sizeof(payload), 8U, 10U, L"C:\\x.dll"))
        return 0;
    original_length = record.UserDataLength;
    if (comtrace_image_lifecycle_extract(&record, 6U, &event) !=
        COMTRACE_IMAGE_LIFECYCLE_INVALID_ARGUMENT) {
        comtrace_image_event_destroy(&event);
        return 0;
    }
    record.UserDataLength = (USHORT)(original_length - sizeof(wchar_t));
    if (comtrace_image_lifecycle_extract(&record, 8U, &event) !=
        COMTRACE_IMAGE_LIFECYCLE_METADATA_UNAVAILABLE) {
        comtrace_image_event_destroy(&event);
        return 0;
    }
    comtrace_image_event_destroy(&event);
    return 1;
}

int main(void)
{
    if (!test_classification() ||
        !test_pointer_width(4U) ||
        !test_pointer_width(8U) ||
        !test_invalid_metadata()) {
        fputs("Image lifecycle tests failed.\n", stderr);
        return 1;
    }
    puts("Image lifecycle tests passed.");
    return 0;
}
