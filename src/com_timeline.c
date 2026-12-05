#include "com_timeline.h"

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int ensure_record_capacity(COMTRACE_TIMELINE *timeline)
{
    size_t capacity;
    COMTRACE_TIMELINE_RECORD *records;

    if (timeline->record_count < timeline->record_capacity) {
        return 1;
    }

    capacity = timeline->record_capacity == 0U
        ? 16U
        : timeline->record_capacity * 2U;

    if (capacity < timeline->record_capacity ||
        capacity > (size_t)-1 / sizeof(*records)) {
        return 0;
    }

    records = (COMTRACE_TIMELINE_RECORD *)realloc(
        timeline->records,
        capacity * sizeof(*records)
    );
    if (records == NULL) {
        return 0;
    }

    timeline->records = records;
    timeline->record_capacity = capacity;
    return 1;
}

static int ensure_pending_capacity(COMTRACE_TIMELINE *timeline)
{
    size_t capacity;
    size_t *indices;

    if (timeline->pending_count < timeline->pending_capacity) {
        return 1;
    }

    capacity = timeline->pending_capacity == 0U
        ? 16U
        : timeline->pending_capacity * 2U;

    if (capacity < timeline->pending_capacity ||
        capacity > (size_t)-1 / sizeof(*indices)) {
        return 0;
    }

    indices = (size_t *)realloc(
        timeline->pending_indices,
        capacity * sizeof(*indices)
    );
    if (indices == NULL) {
        return 0;
    }

    timeline->pending_indices = indices;
    timeline->pending_capacity = capacity;
    return 1;
}


static size_t hash_pending_key(
    const wchar_t *operation,
    DWORD process_id,
    DWORD thread_id,
    BOOL has_call_trace_id,
    ULONGLONG call_trace_id,
    BOOL has_activity_id,
    const GUID *activity_id
)
{
    size_t hash = (size_t)2166136261U;
    const wchar_t *character;
    const unsigned char *byte;
    const void *key_data = NULL;
    size_t key_size = 0U;
    unsigned int key_type;

    for (character = operation; *character != L'\0'; ++character) {
        hash ^= (size_t)*character;
        hash *= (size_t)16777619U;
    }

    hash ^= (size_t)process_id;
    hash *= (size_t)16777619U;
    hash ^= (size_t)thread_id;
    hash *= (size_t)16777619U;

    if (has_call_trace_id) {
        key_type = 1U;
        key_data = &call_trace_id;
        key_size = sizeof(call_trace_id);
    } else if (has_activity_id) {
        key_type = 2U;
        key_data = activity_id;
        key_size = sizeof(*activity_id);
    } else {
        key_type = 3U;
    }

    hash ^= (size_t)key_type;
    hash *= (size_t)16777619U;

    for (byte = (const unsigned char *)key_data;
         key_size > 0U;
         ++byte, --key_size) {
        hash ^= (size_t)*byte;
        hash *= (size_t)16777619U;
    }

    return hash;
}

static size_t hash_pending_record_key(
    const COMTRACE_TIMELINE_RECORD *record
)
{
    BOOL has_activity_id = record->has_activity_ids &&
        record->activity_ids.has_activity_id;

    return hash_pending_key(
        record->operation,
        record->process_id,
        record->thread_id,
        record->has_call_trace_id,
        record->call_trace_id,
        has_activity_id,
        has_activity_id ? &record->activity_ids.activity_id : NULL
    );
}

static size_t hash_pending_event_key(
    const COMTRACE_TIMELINE_EVENT *event
)
{
    BOOL has_activity_id = event->activity_ids != NULL &&
        event->activity_ids->has_activity_id;

    return hash_pending_key(
        event->operation,
        event->process_id,
        event->thread_id,
        event->has_call_trace_id,
        event->call_trace_id,
        has_activity_id,
        has_activity_id ? &event->activity_ids->activity_id : NULL
    );
}

static int ensure_pending_hash_capacity(COMTRACE_TIMELINE *timeline)
{
    size_t capacity = timeline->pending_hash_capacity;
    size_t required;
    size_t *slots;
    size_t record_index;
    size_t slot;

    if (timeline->pending_count == (size_t)-1) {
        return 0;
    }
    required = timeline->pending_count + 1U;

    if (capacity == 0U) {
        capacity = 64U;
    }
    while (capacity < required) {
        if (capacity > (size_t)-1 / 2U) {
            return 0;
        }
        capacity *= 2U;
    }

    if (capacity == timeline->pending_hash_capacity) {
        return 1;
    }
    if (capacity > (size_t)-1 / sizeof(*slots)) {
        return 0;
    }

    slots = (size_t *)malloc(capacity * sizeof(*slots));
    if (slots == NULL) {
        return 0;
    }
    for (slot = 0U; slot < capacity; ++slot) {
        slots[slot] = (size_t)-1;
    }

    for (record_index = 0U;
         record_index < timeline->record_count;
         ++record_index) {
        COMTRACE_TIMELINE_RECORD *record =
            &timeline->records[record_index];
        size_t bucket;
        size_t next_index;

        if (!record->has_start || record->has_stop) {
            continue;
        }

        bucket = hash_pending_record_key(record) % capacity;
        next_index = slots[bucket];
        record->pending_previous_index = (size_t)-1;
        record->pending_next_index = next_index;
        if (next_index != (size_t)-1) {
            timeline->records[next_index].pending_previous_index =
                record_index;
        }
        slots[bucket] = record_index;
    }

    for (slot = 0U; slot < timeline->pending_count; ++slot) {
        record_index = timeline->pending_indices[slot];
        timeline->records[record_index].pending_position = slot;
    }

    free(timeline->pending_hash_slots);
    timeline->pending_hash_slots = slots;
    timeline->pending_hash_capacity = capacity;
    return 1;
}

static void insert_pending_record(
    COMTRACE_TIMELINE *timeline,
    size_t record_index
)
{
    COMTRACE_TIMELINE_RECORD *record =
        &timeline->records[record_index];
    size_t bucket = hash_pending_record_key(record) %
        timeline->pending_hash_capacity;
    size_t next_index = timeline->pending_hash_slots[bucket];

    record->pending_previous_index = (size_t)-1;
    record->pending_next_index = next_index;
    record->pending_position = timeline->pending_count;
    if (next_index != (size_t)-1) {
        timeline->records[next_index].pending_previous_index = record_index;
    }

    timeline->pending_hash_slots[bucket] = record_index;
    timeline->pending_indices[timeline->pending_count] = record_index;
    ++timeline->pending_count;
}

static void remove_pending_record(
    COMTRACE_TIMELINE *timeline,
    size_t record_index
)
{
    COMTRACE_TIMELINE_RECORD *record =
        &timeline->records[record_index];
    size_t bucket = hash_pending_record_key(record) %
        timeline->pending_hash_capacity;
    size_t previous_index = record->pending_previous_index;
    size_t next_index = record->pending_next_index;
    size_t position = record->pending_position;
    size_t last_position = timeline->pending_count - 1U;
    size_t last_index = timeline->pending_indices[last_position];

    if (previous_index == (size_t)-1) {
        timeline->pending_hash_slots[bucket] = next_index;
    } else {
        timeline->records[previous_index].pending_next_index = next_index;
    }

    if (next_index != (size_t)-1) {
        timeline->records[next_index].pending_previous_index =
            previous_index;
    }

    if (position != last_position) {
        timeline->pending_indices[position] = last_index;
        timeline->records[last_index].pending_position = position;
    }
    --timeline->pending_count;

    record->pending_next_index = (size_t)-1;
    record->pending_previous_index = (size_t)-1;
    record->pending_position = (size_t)-1;
}

static int copy_operation(
    wchar_t *destination,
    size_t destination_count,
    const wchar_t *operation
)
{
    size_t length;

    if (operation == NULL || operation[0] == L'\0') {
        return 0;
    }

    length = wcslen(operation);
    if (length >= destination_count) {
        return 0;
    }

    CopyMemory(destination, operation, (length + 1U) * sizeof(wchar_t));
    return 1;
}

static COMTRACE_TIMELINE_MATCH_TYPE get_match_type(
    const COMTRACE_TIMELINE_RECORD *record,
    const COMTRACE_TIMELINE_EVENT *event
)
{
    BOOL record_has_activity_id =
        record->has_activity_ids && record->activity_ids.has_activity_id;
    BOOL event_has_activity_id =
        event->activity_ids != NULL && event->activity_ids->has_activity_id;

    if (record->process_id != event->process_id ||
        record->thread_id != event->thread_id ||
        wcscmp(record->operation, event->operation) != 0) {
        return COMTRACE_TIMELINE_MATCH_NONE;
    }

    if (record->has_call_trace_id || event->has_call_trace_id) {
        if (record->has_call_trace_id &&
            event->has_call_trace_id &&
            record->call_trace_id == event->call_trace_id) {
            return COMTRACE_TIMELINE_MATCH_CALL_TRACE_ID;
        }

        return COMTRACE_TIMELINE_MATCH_NONE;
    }

    if (record_has_activity_id && event_has_activity_id) {
        if (memcmp(
                &record->activity_ids.activity_id,
                &event->activity_ids->activity_id,
                sizeof(GUID)
            ) == 0) {
            return COMTRACE_TIMELINE_MATCH_ACTIVITY_ID;
        }

        return COMTRACE_TIMELINE_MATCH_NONE;
    }

    if (!record_has_activity_id && !event_has_activity_id) {
        return COMTRACE_TIMELINE_MATCH_PROCESS_THREAD;
    }

    return COMTRACE_TIMELINE_MATCH_NONE;
}

static void copy_event_data(
    COMTRACE_TIMELINE_RECORD *record,
    const COMTRACE_TIMELINE_EVENT *event
)
{
    record->has_call_trace_id = event->has_call_trace_id;
    record->call_trace_id = event->call_trace_id;
    record->process_id = event->process_id;
    record->thread_id = event->thread_id;

    if (event->object_identity != NULL) {
        CopyMemory(
            &record->object_identity,
            event->object_identity,
            sizeof(record->object_identity)
        );
        record->has_object_identity = TRUE;
    }

    if (event->activity_ids != NULL) {
        CopyMemory(
            &record->activity_ids,
            event->activity_ids,
            sizeof(record->activity_ids)
        );
        record->has_activity_ids = TRUE;
    }
}

static void merge_activity_ids(
    COMTRACE_TIMELINE_RECORD *record,
    const COMTRACE_ACTIVITY_IDS *activity_ids
)
{
    if (activity_ids == NULL) {
        return;
    }

    if (!record->has_activity_ids) {
        CopyMemory(
            &record->activity_ids,
            activity_ids,
            sizeof(record->activity_ids)
        );
        record->has_activity_ids = TRUE;
        return;
    }

    if (!record->activity_ids.has_activity_id &&
        activity_ids->has_activity_id) {
        record->activity_ids.activity_id = activity_ids->activity_id;
        record->activity_ids.has_activity_id = TRUE;
    }

    if (!record->activity_ids.has_related_activity_id &&
        activity_ids->has_related_activity_id) {
        record->activity_ids.related_activity_id =
            activity_ids->related_activity_id;
        record->activity_ids.has_related_activity_id = TRUE;
    }
}

void comtrace_timeline_init(COMTRACE_TIMELINE *timeline)
{
    if (timeline != NULL) {
        ZeroMemory(timeline, sizeof(*timeline));
    }
}

void comtrace_timeline_destroy(COMTRACE_TIMELINE *timeline)
{
    if (timeline == NULL) {
        return;
    }

    free(timeline->records);
    free(timeline->pending_indices);
    free(timeline->pending_hash_slots);
    ZeroMemory(timeline, sizeof(*timeline));
}

static void update_missing_identifier_counts(
    COMTRACE_TIMELINE *timeline,
    const COMTRACE_TIMELINE_EVENT *event
)
{
    if (!event->has_call_trace_id) {
        ++timeline->missing_call_trace_ids;
    }

    if (event->activity_ids == NULL ||
        !event->activity_ids->has_activity_id) {
        ++timeline->missing_activity_ids;
    }
}

COMTRACE_TIMELINE_STATUS comtrace_timeline_add_event(
    COMTRACE_TIMELINE *timeline,
    const COMTRACE_TIMELINE_EVENT *event
)
{
    size_t record_index;
    size_t candidate_index;
    COMTRACE_TIMELINE_RECORD *record;
    COMTRACE_TIMELINE_MATCH_TYPE match_type;

    if (timeline == NULL ||
        event == NULL ||
        event->operation == NULL ||
        (event->phase != COMTRACE_TIMELINE_PHASE_START &&
         event->phase != COMTRACE_TIMELINE_PHASE_STOP)) {
        return COMTRACE_TIMELINE_INVALID_ARGUMENT;
    }

    if (event->phase == COMTRACE_TIMELINE_PHASE_START) {
        if (!ensure_record_capacity(timeline) ||
            !ensure_pending_capacity(timeline) ||
            !ensure_pending_hash_capacity(timeline)) {
            return COMTRACE_TIMELINE_ALLOCATION_FAILED;
        }

        record_index = timeline->record_count;
        record = &timeline->records[record_index];
        ZeroMemory(record, sizeof(*record));

        if (!copy_operation(
                record->operation,
                _countof(record->operation),
                event->operation)) {
            return COMTRACE_TIMELINE_INVALID_ARGUMENT;
        }

        copy_event_data(record, event);
        record->has_start = TRUE;
        record->start_timestamp = event->timestamp;
        ++timeline->record_count;
        insert_pending_record(timeline, record_index);
        update_missing_identifier_counts(timeline, event);

        return COMTRACE_TIMELINE_SUCCESS;
    }

    candidate_index = timeline->pending_hash_capacity == 0U
        ? (size_t)-1
        : timeline->pending_hash_slots[
            hash_pending_event_key(event) % timeline->pending_hash_capacity
        ];

    while (candidate_index != (size_t)-1) {
        COMTRACE_TIMELINE_RECORD *candidate =
            &timeline->records[candidate_index];
        size_t next_index = candidate->pending_next_index;

        match_type = get_match_type(candidate, event);
        if (match_type != COMTRACE_TIMELINE_MATCH_NONE) {
            record_index = candidate_index;
            record = candidate;
            record->match_type = match_type;
            record->has_stop = TRUE;
            record->stop_timestamp = event->timestamp;
            record->has_hresult = event->has_hresult;
            record->hresult = event->hresult;

            if (event->timestamp >= record->start_timestamp) {
                record->duration_ticks =
                    event->timestamp - record->start_timestamp;
                record->has_duration = TRUE;
            }

            if (!record->has_object_identity &&
                event->object_identity != NULL) {
                CopyMemory(
                    &record->object_identity,
                    event->object_identity,
                    sizeof(record->object_identity)
                );
                record->has_object_identity = TRUE;
            }

            merge_activity_ids(record, event->activity_ids);
            remove_pending_record(timeline, record_index);
            update_missing_identifier_counts(timeline, event);
            return COMTRACE_TIMELINE_SUCCESS;
        }

        candidate_index = next_index;
    }

    if (!ensure_record_capacity(timeline)) {
        return COMTRACE_TIMELINE_ALLOCATION_FAILED;
    }

    record_index = timeline->record_count;
    record = &timeline->records[record_index];
    ZeroMemory(record, sizeof(*record));

    if (!copy_operation(
            record->operation,
            _countof(record->operation),
            event->operation)) {
        return COMTRACE_TIMELINE_INVALID_ARGUMENT;
    }

    copy_event_data(record, event);
    record->has_stop = TRUE;
    record->stop_timestamp = event->timestamp;
    record->has_hresult = event->has_hresult;
    record->hresult = event->hresult;
    ++timeline->record_count;
    ++timeline->unmatched_stops;
    update_missing_identifier_counts(timeline, event);

    return COMTRACE_TIMELINE_SUCCESS;
}

size_t comtrace_timeline_count(const COMTRACE_TIMELINE *timeline)
{
    return timeline == NULL ? 0U : timeline->record_count;
}

size_t comtrace_timeline_pending_count(const COMTRACE_TIMELINE *timeline)
{
    return timeline == NULL ? 0U : timeline->pending_count;
}

const COMTRACE_TIMELINE_RECORD *comtrace_timeline_get(
    const COMTRACE_TIMELINE *timeline,
    size_t index
)
{
    if (timeline == NULL || index >= timeline->record_count) {
        return NULL;
    }

    return &timeline->records[index];
}
