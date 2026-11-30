#include "event_record.h"

#include <stdlib.h>
#include <string.h>

#ifdef COMTRACE_EVENT_RECORD_TESTING
static LONG test_allocation_failure_call = -1;
static LONG test_allocation_call_count;
static LONG test_outstanding_allocations;

void comtrace_event_record_test_fail_allocation_on_call(LONG call_index)
{
    test_allocation_failure_call = call_index;
    test_allocation_call_count = 0;
}

LONG comtrace_event_record_test_outstanding_allocations(void)
{
    return test_outstanding_allocations;
}

static BOOL event_record_should_fail_allocation(void)
{
    LONG call_index = InterlockedIncrement(&test_allocation_call_count) - 1;
    return call_index == test_allocation_failure_call;
}
#endif

static void *event_record_allocate(size_t size)
{
#ifdef COMTRACE_EVENT_RECORD_TESTING
    void *allocation;

    if (event_record_should_fail_allocation()) {
        return NULL;
    }

    allocation = malloc(size);
    if (allocation != NULL) {
        InterlockedIncrement(&test_outstanding_allocations);
    }
    return allocation;
#else
    return malloc(size);
#endif
}

static void *event_record_allocate_zero(size_t count, size_t size)
{
#ifdef COMTRACE_EVENT_RECORD_TESTING
    void *allocation;

    if (event_record_should_fail_allocation()) {
        return NULL;
    }

    allocation = calloc(count, size);
    if (allocation != NULL) {
        InterlockedIncrement(&test_outstanding_allocations);
    }
    return allocation;
#else
    return calloc(count, size);
#endif
}

static void event_record_release(void *allocation)
{
    if (allocation == NULL) {
        return;
    }

#ifdef COMTRACE_EVENT_RECORD_TESTING
    InterlockedDecrement(&test_outstanding_allocations);
#endif
    free(allocation);
}

static void release_owned_record(COMTRACE_OWNED_EVENT_RECORD *record)
{
    USHORT index;

    if (record == NULL) {
        return;
    }

    if (record->extended_data != NULL) {
        for (index = 0U; index < record->extended_data_count; ++index) {
            if (record->extended_data[index].DataPtr != 0ULL) {
                event_record_release((void *)(ULONG_PTR)record->extended_data[index].DataPtr);
            }
        }
    }

    event_record_release(record->extended_data);
    event_record_release(record->user_data);
    event_record_release(record);
}

COMTRACE_EVENT_RECORD_STATUS comtrace_event_record_copy(
    const EVENT_RECORD *source,
    COMTRACE_OWNED_EVENT_RECORD **destination
)
{
    COMTRACE_OWNED_EVENT_RECORD *owned;
    USHORT index;

    if (destination == NULL) {
        return COMTRACE_EVENT_RECORD_INVALID_ARGUMENT;
    }

    *destination = NULL;

    if (source == NULL) {
        return COMTRACE_EVENT_RECORD_INVALID_ARGUMENT;
    }

    if ((source->UserDataLength != 0U && source->UserData == NULL) ||
        (source->ExtendedDataCount != 0U && source->ExtendedData == NULL)) {
        return COMTRACE_EVENT_RECORD_INVALID_SOURCE;
    }

    owned = (COMTRACE_OWNED_EVENT_RECORD *)event_record_allocate_zero(1U, sizeof(*owned));

    if (owned == NULL) {
        return COMTRACE_EVENT_RECORD_ALLOCATION_FAILED;
    }

    owned->record = *source;
    owned->record.UserContext = NULL;
    owned->record.UserData = NULL;
    owned->record.ExtendedData = NULL;

    if (source->UserDataLength != 0U) {
        owned->user_data = (BYTE *)event_record_allocate((size_t)source->UserDataLength);

        if (owned->user_data == NULL) {
            release_owned_record(owned);
            return COMTRACE_EVENT_RECORD_ALLOCATION_FAILED;
        }

        memcpy(
            owned->user_data,
            source->UserData,
            (size_t)source->UserDataLength
        );

        owned->record.UserData = owned->user_data;
    }

    if (source->ExtendedDataCount != 0U) {
        owned->extended_data = (EVENT_HEADER_EXTENDED_DATA_ITEM *)event_record_allocate_zero(
            (size_t)source->ExtendedDataCount,
            sizeof(*owned->extended_data)
        );

        if (owned->extended_data == NULL) {
            release_owned_record(owned);
            return COMTRACE_EVENT_RECORD_ALLOCATION_FAILED;
        }

        owned->extended_data_count = source->ExtendedDataCount;

        for (index = 0U; index < source->ExtendedDataCount; ++index) {
            const BYTE *source_data;
            BYTE *data_copy;

            owned->extended_data[index] = source->ExtendedData[index];
            owned->extended_data[index].DataPtr = 0ULL;

            if (source->ExtendedData[index].DataSize == 0U) {
                continue;
            }

            source_data = (const BYTE *)(ULONG_PTR)
                source->ExtendedData[index].DataPtr;

            if (source_data == NULL) {
                release_owned_record(owned);
                return COMTRACE_EVENT_RECORD_INVALID_SOURCE;
            }

            data_copy = (BYTE *)event_record_allocate(
                (size_t)source->ExtendedData[index].DataSize
            );

            if (data_copy == NULL) {
                release_owned_record(owned);
                return COMTRACE_EVENT_RECORD_ALLOCATION_FAILED;
            }

            memcpy(
                data_copy,
                source_data,
                (size_t)source->ExtendedData[index].DataSize
            );

            owned->extended_data[index].DataPtr =
                (ULONGLONG)(ULONG_PTR)data_copy;
        }

        owned->record.ExtendedData = owned->extended_data;
    }

    *destination = owned;
    return COMTRACE_EVENT_RECORD_SUCCESS;
}

void comtrace_event_record_destroy(COMTRACE_OWNED_EVENT_RECORD *record)
{
    release_owned_record(record);
}