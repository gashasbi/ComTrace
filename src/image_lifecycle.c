#include "image_lifecycle.h"

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static const GUID image_provider_id = {
    0x2cb15d1d,
    0x5fc1,
    0x11d2,
    { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x11, 0xf5, 0x18 }
};

static COMTRACE_IMAGE_EVENT_TYPE get_event_type(USHORT opcode)
{
    switch (opcode) {
    case 10U: return COMTRACE_IMAGE_EVENT_LOAD;
    case 2U: return COMTRACE_IMAGE_EVENT_UNLOAD;
    case 3U: return COMTRACE_IMAGE_EVENT_DC_START;
    case 4U: return COMTRACE_IMAGE_EVENT_DC_END;
    default: return COMTRACE_IMAGE_EVENT_UNKNOWN;
    }
}

static int range_valid(size_t size, size_t offset, size_t length)
{
    return offset <= size && length <= size - offset;
}

static int read_pointer_value(
    const BYTE *data,
    size_t size,
    size_t offset,
    ULONG pointer_size,
    ULONGLONG *value)
{
    if (!range_valid(size, offset, pointer_size)) return 0;
    *value = 0ULL;
    memcpy(value, data + offset, pointer_size);
    return 1;
}

BOOL comtrace_image_lifecycle_is_event(const EVENT_RECORD *event_record)
{
    if (event_record == NULL ||
        memcmp(&event_record->EventHeader.ProviderId, &image_provider_id,
            sizeof(image_provider_id)) != 0) {
        return FALSE;
    }
    return get_event_type(event_record->EventHeader.EventDescriptor.Opcode) !=
        COMTRACE_IMAGE_EVENT_UNKNOWN;
}

COMTRACE_IMAGE_LIFECYCLE_STATUS comtrace_image_lifecycle_extract(
    const EVENT_RECORD *event_record,
    ULONG pointer_size,
    COMTRACE_IMAGE_EVENT *image_event)
{
    const BYTE *data;
    size_t size;
    size_t offset;
    size_t path_offset;
    size_t path_characters;
    size_t index;
    DWORD fields[4];
    ULONGLONG image_base;
    ULONGLONG image_size;
    ULONGLONG default_base;
    wchar_t *path;

    if (image_event == NULL) return COMTRACE_IMAGE_LIFECYCLE_INVALID_ARGUMENT;
    ZeroMemory(image_event, sizeof(*image_event));
    if (event_record == NULL || !comtrace_image_lifecycle_is_event(event_record) ||
        (pointer_size != 4U && pointer_size != 8U) ||
        event_record->UserData == NULL) {
        return COMTRACE_IMAGE_LIFECYCLE_INVALID_ARGUMENT;
    }

    data = (const BYTE *)event_record->UserData;
    size = event_record->UserDataLength;
    offset = 0U;
    if (!read_pointer_value(data, size, offset, pointer_size, &image_base))
        return COMTRACE_IMAGE_LIFECYCLE_METADATA_UNAVAILABLE;
    offset += pointer_size;
    if (!read_pointer_value(data, size, offset, pointer_size, &image_size))
        return COMTRACE_IMAGE_LIFECYCLE_METADATA_UNAVAILABLE;
    offset += pointer_size;

    if (!range_valid(size, offset, sizeof(fields)))
        return COMTRACE_IMAGE_LIFECYCLE_METADATA_UNAVAILABLE;
    memcpy(fields, data + offset, sizeof(fields));
    offset += sizeof(fields);

    if (!read_pointer_value(data, size, offset, pointer_size, &default_base))
        return COMTRACE_IMAGE_LIFECYCLE_METADATA_UNAVAILABLE;
    offset += pointer_size;
    if (!range_valid(size, offset, sizeof(DWORD) * 4U))
        return COMTRACE_IMAGE_LIFECYCLE_METADATA_UNAVAILABLE;
    offset += sizeof(DWORD) * 4U;
    path_offset = offset;

    if (path_offset >= size || (size - path_offset) < sizeof(wchar_t) ||
        ((size - path_offset) % sizeof(wchar_t)) != 0U) {
        return COMTRACE_IMAGE_LIFECYCLE_METADATA_UNAVAILABLE;
    }
    path_characters = (size - path_offset) / sizeof(wchar_t);
    for (index = 0U; index < path_characters; ++index) {
        wchar_t character;
        memcpy(&character, data + path_offset + index * sizeof(wchar_t), sizeof(character));
        if (character == 0) break;
    }
    if (index == path_characters) return COMTRACE_IMAGE_LIFECYCLE_METADATA_UNAVAILABLE;

    path = (wchar_t *)malloc((index + 1U) * sizeof(wchar_t));
    if (path == NULL) return COMTRACE_IMAGE_LIFECYCLE_ALLOCATION_FAILED;
    if (index != 0U) memcpy(path, data + path_offset, index * sizeof(wchar_t));
    path[index] = 0;

    image_event->type = get_event_type(event_record->EventHeader.EventDescriptor.Opcode);
    image_event->process_id = fields[0];
    image_event->image_base = image_base;
    image_event->image_size = image_size;
    image_event->image_checksum = fields[1];
    image_event->time_date_stamp = fields[2];
    image_event->default_base = default_base;
    image_event->timestamp = event_record->EventHeader.TimeStamp.QuadPart;
    image_event->image_path = path;
    return COMTRACE_IMAGE_LIFECYCLE_SUCCESS;
}

void comtrace_image_event_destroy(COMTRACE_IMAGE_EVENT *image_event)
{
    if (image_event == NULL) return;
    free(image_event->image_path);
    ZeroMemory(image_event, sizeof(*image_event));
}

void comtrace_image_lifecycle_catalog_init(COMTRACE_IMAGE_LIFECYCLE_CATALOG *catalog)
{
    if (catalog != NULL) ZeroMemory(catalog, sizeof(*catalog));
}

void comtrace_image_lifecycle_catalog_destroy(COMTRACE_IMAGE_LIFECYCLE_CATALOG *catalog)
{
    size_t index;
    if (catalog == NULL) return;
    for (index = 0U; index < catalog->count; ++index)
        free(catalog->items[index].image_path);
    free(catalog->items);
    ZeroMemory(catalog, sizeof(*catalog));
}

COMTRACE_IMAGE_LIFECYCLE_STATUS comtrace_image_lifecycle_catalog_add(
    COMTRACE_IMAGE_LIFECYCLE_CATALOG *catalog,
    const COMTRACE_IMAGE_EVENT *image_event)
{
    COMTRACE_IMAGE_EVENT *items;
    wchar_t *path_copy;
    size_t path_length;
    size_t index;
    size_t next_capacity;

    if (catalog == NULL || image_event == NULL ||
        image_event->type <= COMTRACE_IMAGE_EVENT_UNKNOWN ||
        image_event->type > COMTRACE_IMAGE_EVENT_DC_END ||
        image_event->image_path == NULL || image_event->record_index == 0ULL) {
        return COMTRACE_IMAGE_LIFECYCLE_INVALID_ARGUMENT;
    }
    if (catalog->count > catalog->capacity ||
        (catalog->count != 0U && catalog->items == NULL) ||
        (catalog->capacity != 0U && catalog->items == NULL) ||
        catalog->count == SIZE_MAX) {
        return COMTRACE_IMAGE_LIFECYCLE_OVERFLOW;
    }
    for (index = 0U; index < catalog->count; ++index) {
        if (catalog->items[index].record_index == image_event->record_index)
            return COMTRACE_IMAGE_LIFECYCLE_INVALID_ARGUMENT;
    }
    switch (image_event->type) {
    case COMTRACE_IMAGE_EVENT_LOAD:
        if (catalog->load_events == ULLONG_MAX) return COMTRACE_IMAGE_LIFECYCLE_OVERFLOW;
        break;
    case COMTRACE_IMAGE_EVENT_UNLOAD:
        if (catalog->unload_events == ULLONG_MAX) return COMTRACE_IMAGE_LIFECYCLE_OVERFLOW;
        break;
    case COMTRACE_IMAGE_EVENT_DC_START:
        if (catalog->dc_start_events == ULLONG_MAX) return COMTRACE_IMAGE_LIFECYCLE_OVERFLOW;
        break;
    case COMTRACE_IMAGE_EVENT_DC_END:
        if (catalog->dc_end_events == ULLONG_MAX) return COMTRACE_IMAGE_LIFECYCLE_OVERFLOW;
        break;
    default:
        return COMTRACE_IMAGE_LIFECYCLE_INVALID_ARGUMENT;
    }

    path_length = wcslen(image_event->image_path);
    if (path_length >= SIZE_MAX / sizeof(wchar_t))
        return COMTRACE_IMAGE_LIFECYCLE_OVERFLOW;
    path_copy = (wchar_t *)malloc((path_length + 1U) * sizeof(wchar_t));
    if (path_copy == NULL) return COMTRACE_IMAGE_LIFECYCLE_ALLOCATION_FAILED;
    memcpy(path_copy, image_event->image_path, (path_length + 1U) * sizeof(wchar_t));

    if (catalog->count >= catalog->capacity) {
        next_capacity = catalog->capacity == 0U ? 8U : catalog->capacity;
        if (catalog->capacity != 0U) {
            if (next_capacity > SIZE_MAX / 2U) {
                free(path_copy);
                return COMTRACE_IMAGE_LIFECYCLE_OVERFLOW;
            }
            next_capacity *= 2U;
        }
        if (next_capacity > SIZE_MAX / sizeof(*items)) {
            free(path_copy);
            return COMTRACE_IMAGE_LIFECYCLE_OVERFLOW;
        }
        items = (COMTRACE_IMAGE_EVENT *)realloc(catalog->items, next_capacity * sizeof(*items));
        if (items == NULL) {
            free(path_copy);
            return COMTRACE_IMAGE_LIFECYCLE_ALLOCATION_FAILED;
        }
        catalog->items = items;
        catalog->capacity = next_capacity;
    }

    catalog->items[catalog->count] = *image_event;
    catalog->items[catalog->count].image_path = path_copy;
    ++catalog->count;
    switch (image_event->type) {
    case COMTRACE_IMAGE_EVENT_LOAD: ++catalog->load_events; break;
    case COMTRACE_IMAGE_EVENT_UNLOAD: ++catalog->unload_events; break;
    case COMTRACE_IMAGE_EVENT_DC_START: ++catalog->dc_start_events; break;
    case COMTRACE_IMAGE_EVENT_DC_END: ++catalog->dc_end_events; break;
    default: break;
    }
    return COMTRACE_IMAGE_LIFECYCLE_SUCCESS;
}

const wchar_t *comtrace_image_lifecycle_event_name(COMTRACE_IMAGE_EVENT_TYPE type)
{
    switch (type) {
    case COMTRACE_IMAGE_EVENT_LOAD: return L"load";
    case COMTRACE_IMAGE_EVENT_UNLOAD: return L"unload";
    case COMTRACE_IMAGE_EVENT_DC_START: return L"dc_start";
    case COMTRACE_IMAGE_EVENT_DC_END: return L"dc_end";
    default: return L"unknown";
    }
}
