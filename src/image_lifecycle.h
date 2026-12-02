#ifndef COMTRACE_IMAGE_LIFECYCLE_H
#define COMTRACE_IMAGE_LIFECYCLE_H

#include <stddef.h>
#include <windows.h>
#include <evntcons.h>

typedef enum {
    COMTRACE_IMAGE_EVENT_UNKNOWN = 0,
    COMTRACE_IMAGE_EVENT_LOAD,
    COMTRACE_IMAGE_EVENT_UNLOAD,
    COMTRACE_IMAGE_EVENT_DC_START,
    COMTRACE_IMAGE_EVENT_DC_END
} COMTRACE_IMAGE_EVENT_TYPE;

typedef struct {
    COMTRACE_IMAGE_EVENT_TYPE type;
    DWORD process_id;
    ULONGLONG image_base;
    ULONGLONG image_size;
    DWORD image_checksum;
    DWORD time_date_stamp;
    ULONGLONG default_base;
    LONGLONG timestamp;
    ULONGLONG record_index;
    wchar_t *image_path;
} COMTRACE_IMAGE_EVENT;

typedef struct {
    COMTRACE_IMAGE_EVENT *items;
    size_t count;
    size_t capacity;
    ULONGLONG load_events;
    ULONGLONG unload_events;
    ULONGLONG dc_start_events;
    ULONGLONG dc_end_events;
} COMTRACE_IMAGE_LIFECYCLE_CATALOG;

typedef enum {
    COMTRACE_IMAGE_LIFECYCLE_SUCCESS = 0,
    COMTRACE_IMAGE_LIFECYCLE_INVALID_ARGUMENT,
    COMTRACE_IMAGE_LIFECYCLE_METADATA_UNAVAILABLE,
    COMTRACE_IMAGE_LIFECYCLE_ALLOCATION_FAILED,
    COMTRACE_IMAGE_LIFECYCLE_OVERFLOW
} COMTRACE_IMAGE_LIFECYCLE_STATUS;

BOOL comtrace_image_lifecycle_is_event(const EVENT_RECORD *event_record);
COMTRACE_IMAGE_LIFECYCLE_STATUS comtrace_image_lifecycle_extract(
    const EVENT_RECORD *event_record,
    ULONG pointer_size,
    COMTRACE_IMAGE_EVENT *image_event
);
void comtrace_image_event_destroy(COMTRACE_IMAGE_EVENT *image_event);
void comtrace_image_lifecycle_catalog_init(COMTRACE_IMAGE_LIFECYCLE_CATALOG *catalog);
void comtrace_image_lifecycle_catalog_destroy(COMTRACE_IMAGE_LIFECYCLE_CATALOG *catalog);
COMTRACE_IMAGE_LIFECYCLE_STATUS comtrace_image_lifecycle_catalog_add(
    COMTRACE_IMAGE_LIFECYCLE_CATALOG *catalog,
    const COMTRACE_IMAGE_EVENT *image_event
);
const wchar_t *comtrace_image_lifecycle_event_name(COMTRACE_IMAGE_EVENT_TYPE type);

#endif
