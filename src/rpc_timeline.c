#include "rpc_timeline.h"

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static void increment_count(ULONGLONG *value)
{
    if (*value != (ULONGLONG)-1) {
        ++(*value);
    }
}

static int ensure_record_capacity(COMTRACE_RPC_TIMELINE *timeline)
{
    size_t capacity;
    COMTRACE_RPC_TIMELINE_RECORD *records;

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

    records = (COMTRACE_RPC_TIMELINE_RECORD *)realloc(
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

static int ensure_pending_capacity(COMTRACE_RPC_TIMELINE *timeline)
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
    BOOL has_activity_id,
    const GUID *activity_id,
    BOOL has_related_activity_id,
    const GUID *related_activity_id,
    DWORD process_id,
    DWORD thread_id
)
{
    size_t hash = (size_t)2166136261U;
    const wchar_t *character;
    const unsigned char *byte;
    const GUID *key_guid = NULL;
    size_t key_size = 0U;
    unsigned int key_type;

    for (character = operation; *character != L'\0'; ++character) {
        hash ^= (size_t)*character;
        hash *= (size_t)16777619U;
    }

    if (has_activity_id) {
        key_type = 1U;
        key_guid = activity_id;
        key_size = sizeof(*activity_id);
    } else if (has_related_activity_id) {
        key_type = 2U;
        key_guid = related_activity_id;
        key_size = sizeof(*related_activity_id);
    } else {
        key_type = 3U;
    }

    hash ^= (size_t)key_type;
    hash *= (size_t)16777619U;

    if (key_guid != NULL) {
        for (byte = (const unsigned char *)key_guid;
             key_size > 0U;
             ++byte, --key_size) {
            hash ^= (size_t)*byte;
            hash *= (size_t)16777619U;
        }
    } else {
        hash ^= (size_t)process_id;
        hash *= (size_t)16777619U;
        hash ^= (size_t)thread_id;
        hash *= (size_t)16777619U;
    }

    return hash;
}

static size_t hash_pending_record_key(
    const COMTRACE_RPC_TIMELINE_RECORD *record
)
{
    return hash_pending_key(
        record->operation,
        record->has_activity_id,
        &record->activity_id,
        record->has_related_activity_id,
        &record->related_activity_id,
        record->process_id,
        record->thread_id
    );
}

static size_t hash_pending_event_key(
    const COMTRACE_RPC_TIMELINE_EVENT *event
)
{
    BOOL has_activity_id = event->activity_ids != NULL &&
        event->activity_ids->has_activity_id;
    BOOL has_related_activity_id = event->activity_ids != NULL &&
        event->activity_ids->has_related_activity_id;
    const GUID *activity_id = has_activity_id
        ? &event->activity_ids->activity_id
        : NULL;
    const GUID *related_activity_id = has_related_activity_id
        ? &event->activity_ids->related_activity_id
        : NULL;

    return hash_pending_key(
        event->operation,
        has_activity_id,
        activity_id,
        has_related_activity_id,
        related_activity_id,
        event->process_id,
        event->thread_id
    );
}

static int pending_record_matches_event(
    const COMTRACE_RPC_TIMELINE_RECORD *record,
    const COMTRACE_RPC_TIMELINE_EVENT *event
)
{
    BOOL event_has_activity_id = event->activity_ids != NULL &&
        event->activity_ids->has_activity_id;
    BOOL event_has_related_activity_id = event->activity_ids != NULL &&
        event->activity_ids->has_related_activity_id;

    if (wcscmp(record->operation, event->operation) != 0) {
        return 0;
    }

    if (event_has_activity_id) {
        return record->has_activity_id &&
            memcmp(
                &record->activity_id,
                &event->activity_ids->activity_id,
                sizeof(GUID)
            ) == 0;
    }

    if (event_has_related_activity_id) {
        return !record->has_activity_id &&
            record->has_related_activity_id &&
            memcmp(
                &record->related_activity_id,
                &event->activity_ids->related_activity_id,
                sizeof(GUID)
            ) == 0;
    }

    return !record->has_activity_id &&
        !record->has_related_activity_id &&
        record->process_id == event->process_id &&
        record->thread_id == event->thread_id;
}

static int ensure_pending_hash_capacity(COMTRACE_RPC_TIMELINE *timeline)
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

    for (record_index = 0U; record_index < timeline->record_count; ++record_index) {
        COMTRACE_RPC_TIMELINE_RECORD *record =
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
            timeline->records[next_index].pending_previous_index = record_index;
        }
        slots[bucket] = record_index;
    }

    free(timeline->pending_hash_slots);
    timeline->pending_hash_slots = slots;
    timeline->pending_hash_capacity = capacity;
    return 1;
}

static void insert_pending_record(
    COMTRACE_RPC_TIMELINE *timeline,
    size_t record_index
)
{
    COMTRACE_RPC_TIMELINE_RECORD *record =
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
    COMTRACE_RPC_TIMELINE *timeline,
    size_t record_index
)
{
    COMTRACE_RPC_TIMELINE_RECORD *record =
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
        timeline->records[next_index].pending_previous_index = previous_index;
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
    size_t capacity,
    const wchar_t *source
)
{
    size_t length;

    if (source == NULL || source[0] == L'\0') {
        return 0;
    }

    length = wcslen(source);
    if (length >= capacity) {
        return 0;
    }

    CopyMemory(destination, source, (length + 1U) * sizeof(wchar_t));
    return 1;
}

static int copy_optional_string(
    wchar_t *destination,
    size_t capacity,
    const wchar_t *source
)
{
    size_t length;

    if (source == NULL || source[0] == L'\0') {
        return 1;
    }

    length = wcslen(source);
    if (length >= capacity) {
        return 0;
    }

    CopyMemory(destination, source, (length + 1U) * sizeof(wchar_t));
    return 1;
}

static COMTRACE_RPC_ROLE get_role(const wchar_t *operation)
{
    if (wcscmp(operation, L"RpcClientCall") == 0) {
        return COMTRACE_RPC_ROLE_CLIENT;
    }
    if (wcscmp(operation, L"RpcServerCall") == 0) {
        return COMTRACE_RPC_ROLE_SERVER;
    }
    if (wcscmp(operation, L"FunctionTrace") == 0 ||
        wcscmp(operation, L"FunctionTraceStart16") == 0) {
        return COMTRACE_RPC_ROLE_FUNCTION;
    }
    return COMTRACE_RPC_ROLE_UNKNOWN;
}

static COMTRACE_RPC_LOCATION get_location(const wchar_t *protocol)
{
    if (protocol == NULL) {
        return COMTRACE_RPC_LOCATION_UNKNOWN;
    }
    if (_wcsicmp(protocol, L"ncalrpc") == 0) {
        return COMTRACE_RPC_LOCATION_LOCAL;
    }
    if (_wcsicmp(protocol, L"ncacn_ip_tcp") == 0 ||
        _wcsicmp(protocol, L"ncacn_http") == 0) {
        return COMTRACE_RPC_LOCATION_NETWORK;
    }
    return COMTRACE_RPC_LOCATION_UNKNOWN;
}

static void copy_event_metadata(
    COMTRACE_RPC_TIMELINE_RECORD *record,
    const COMTRACE_RPC_TIMELINE_EVENT *event
)
{
    if (event->activity_ids != NULL) {
        if (event->activity_ids->has_activity_id) {
            record->activity_id = event->activity_ids->activity_id;
            record->has_activity_id = TRUE;
        }
        if (event->activity_ids->has_related_activity_id) {
            record->related_activity_id = event->activity_ids->related_activity_id;
            record->has_related_activity_id = TRUE;
        }
    }

    if (!record->has_interface_uuid && event->has_interface_uuid) {
        record->interface_uuid = event->interface_uuid;
        record->has_interface_uuid = TRUE;
    }
    if (!record->has_procedure_number && event->has_procedure_number) {
        record->procedure_number = event->procedure_number;
        record->has_procedure_number = TRUE;
    }
    if (record->protocol[0] == L'\0' &&
        copy_optional_string(record->protocol, _countof(record->protocol), event->protocol)) {
        record->location = get_location(record->protocol);
    }
    if (record->network_address[0] == L'\0') {
        (void)copy_optional_string(
            record->network_address,
            _countof(record->network_address),
            event->network_address
        );
    }
    if (record->endpoint[0] == L'\0') {
        (void)copy_optional_string(
            record->endpoint,
            _countof(record->endpoint),
            event->endpoint
        );
    }
}

static COMTRACE_RPC_TIMELINE_MATCH_TYPE get_match_type(
    const COMTRACE_RPC_TIMELINE_RECORD *record,
    const COMTRACE_RPC_TIMELINE_EVENT *event
)
{
    BOOL event_has_activity = event->activity_ids != NULL &&
        event->activity_ids->has_activity_id;
    BOOL event_has_related_activity = event->activity_ids != NULL &&
        event->activity_ids->has_related_activity_id;

    if (wcscmp(record->operation, event->operation) != 0 ||
        record->has_activity_id != event_has_activity ||
        (record->has_interface_uuid && event->has_interface_uuid &&
         memcmp(&record->interface_uuid, &event->interface_uuid, sizeof(GUID)) != 0) ||
        (record->has_procedure_number && event->has_procedure_number &&
         record->procedure_number != event->procedure_number) ||
        (record->protocol[0] != L'\0' &&
         event->protocol != NULL && event->protocol[0] != L'\0' &&
         _wcsicmp(record->protocol, event->protocol) != 0) ||
        (record->endpoint[0] != L'\0' &&
         event->endpoint != NULL && event->endpoint[0] != L'\0' &&
         _wcsicmp(record->endpoint, event->endpoint) != 0) ||
        (record->network_address[0] != L'\0' &&
         event->network_address != NULL && event->network_address[0] != L'\0' &&
         _wcsicmp(record->network_address, event->network_address) != 0)) {
        return COMTRACE_RPC_TIMELINE_MATCH_NONE;
    }

    if (record->has_activity_id) {
        if (memcmp(
                &record->activity_id,
                &event->activity_ids->activity_id,
                sizeof(GUID)
            ) == 0) {
            if (record->has_related_activity_id &&
                event_has_related_activity &&
                memcmp(
                    &record->related_activity_id,
                    &event->activity_ids->related_activity_id,
                    sizeof(GUID)
                ) != 0) {
                return COMTRACE_RPC_TIMELINE_MATCH_NONE;
            }
            return COMTRACE_RPC_TIMELINE_MATCH_ACTIVITY_ID;
        }
        return COMTRACE_RPC_TIMELINE_MATCH_NONE;
    }

    if (record->has_related_activity_id || event_has_related_activity) {
        if (record->has_related_activity_id &&
            event_has_related_activity &&
            memcmp(
                &record->related_activity_id,
                &event->activity_ids->related_activity_id,
                sizeof(GUID)
            ) == 0) {
            return COMTRACE_RPC_TIMELINE_MATCH_RELATED_ACTIVITY_ID;
        }
        return COMTRACE_RPC_TIMELINE_MATCH_NONE;
    }

    if (record->process_id == event->process_id &&
        record->thread_id == event->thread_id) {
        return COMTRACE_RPC_TIMELINE_MATCH_PROCESS_THREAD;
    }

    return COMTRACE_RPC_TIMELINE_MATCH_NONE;
}

void comtrace_rpc_timeline_init(COMTRACE_RPC_TIMELINE *timeline)
{
    if (timeline != NULL) {
        ZeroMemory(timeline, sizeof(*timeline));
    }
}

void comtrace_rpc_timeline_destroy(COMTRACE_RPC_TIMELINE *timeline)
{
    if (timeline == NULL) {
        return;
    }

    free(timeline->records);
    free(timeline->pending_indices);
    free(timeline->pending_hash_slots);
    ZeroMemory(timeline, sizeof(*timeline));
}

COMTRACE_RPC_TIMELINE_STATUS comtrace_rpc_timeline_add_event(
    COMTRACE_RPC_TIMELINE *timeline,
    const COMTRACE_RPC_TIMELINE_EVENT *event
)
{
    size_t record_index;
    size_t selected_record_index = (size_t)-1;
    size_t cross_candidate_index = (size_t)-1;
    size_t cross_candidate_count = 0U;
    size_t bucket;
    size_t candidate_index;
    BOOL ambiguous_match = FALSE;
    COMTRACE_RPC_TIMELINE_RECORD *record;
    COMTRACE_RPC_TIMELINE_MATCH_TYPE match_type;
    COMTRACE_RPC_TIMELINE_MATCH_TYPE selected_match_type =
        COMTRACE_RPC_TIMELINE_MATCH_NONE;
    COMTRACE_RPC_TIMELINE_MATCH_TYPE cross_match_type =
        COMTRACE_RPC_TIMELINE_MATCH_NONE;

    if (timeline == NULL ||
        event == NULL ||
        event->operation == NULL ||
        event->operation[0] == L'\0' ||
        (event->phase != COMTRACE_RPC_TIMELINE_PHASE_START &&
         event->phase != COMTRACE_RPC_TIMELINE_PHASE_STOP)) {
        return COMTRACE_RPC_TIMELINE_INVALID_ARGUMENT;
    }

    if (event->phase == COMTRACE_RPC_TIMELINE_PHASE_START) {
        if (!ensure_record_capacity(timeline) ||
            !ensure_pending_capacity(timeline) ||
            !ensure_pending_hash_capacity(timeline)) {
            return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
        }

        record_index = timeline->record_count;
        record = &timeline->records[record_index];
        ZeroMemory(record, sizeof(*record));
        if (!copy_operation(
                record->operation,
                _countof(record->operation),
                event->operation
            )) {
            return COMTRACE_RPC_TIMELINE_INVALID_ARGUMENT;
        }

        record->process_id = event->process_id;
        record->thread_id = event->thread_id;
        record->role = get_role(event->operation);
        record->start_timestamp = event->timestamp;
        record->has_start = TRUE;
        copy_event_metadata(record, event);
        ++timeline->record_count;
        insert_pending_record(timeline, record_index);

        if (event->activity_ids == NULL ||
            !event->activity_ids->has_activity_id) {
            increment_count(&timeline->missing_activity_ids);
        }
        return COMTRACE_RPC_TIMELINE_SUCCESS;
    }

    bucket = hash_pending_event_key(event) %
        (timeline->pending_hash_capacity == 0U
            ? 1U
            : timeline->pending_hash_capacity);
    candidate_index = timeline->pending_hash_capacity == 0U
        ? (size_t)-1
        : timeline->pending_hash_slots[bucket];

    while (candidate_index != (size_t)-1) {
        const COMTRACE_RPC_TIMELINE_RECORD *candidate =
            &timeline->records[candidate_index];
        size_t next_index = candidate->pending_next_index;

        if (pending_record_matches_event(candidate, event)) {
            match_type = get_match_type(candidate, event);
            if (match_type != COMTRACE_RPC_TIMELINE_MATCH_NONE) {
                if (candidate->process_id == event->process_id &&
                    candidate->thread_id == event->thread_id) {
                    selected_record_index = candidate_index;
                    selected_match_type = match_type;
                    break;
                }

                if (cross_candidate_count == 0U) {
                    cross_candidate_index = candidate_index;
                    cross_match_type = match_type;
                    cross_candidate_count = 1U;
                } else {
                    cross_candidate_count = 2U;
                }
            }
        }

        candidate_index = next_index;
    }

    if (selected_record_index == (size_t)-1) {
        if (cross_candidate_count == 1U) {
            selected_record_index = cross_candidate_index;
            selected_match_type = cross_match_type;
        } else if (cross_candidate_count > 1U) {
            ambiguous_match = TRUE;
        }
    }

    if (selected_record_index != (size_t)-1) {
        record = &timeline->records[selected_record_index];
        remove_pending_record(timeline, selected_record_index);
        record->match_type = selected_match_type;
        record->has_stop = TRUE;
        record->stop_process_id = event->process_id;
        record->stop_thread_id = event->thread_id;
        record->stop_timestamp = event->timestamp;
        record->has_status = event->has_status;
        record->status = event->status;
        record->status_is_failure = event->has_status && event->status != 0U;
        if (event->timestamp >= record->start_timestamp) {
            record->duration_ticks = event->timestamp - record->start_timestamp;
            record->has_duration = TRUE;
        } else {
            record->invalid_duration_order = TRUE;
            increment_count(&timeline->invalid_duration_orders);
        }
        if (!record->has_related_activity_id &&
            event->activity_ids != NULL &&
            event->activity_ids->has_related_activity_id) {
            record->related_activity_id =
                event->activity_ids->related_activity_id;
            record->has_related_activity_id = TRUE;
        }
        if (!record->has_interface_uuid ||
            !record->has_procedure_number ||
            record->protocol[0] == L'\0' ||
            record->endpoint[0] == L'\0') {
            copy_event_metadata(record, event);
        }

        if (event->activity_ids == NULL ||
            !event->activity_ids->has_activity_id) {
            increment_count(&timeline->missing_activity_ids);
        }
        return COMTRACE_RPC_TIMELINE_SUCCESS;
    }

    if (!ensure_record_capacity(timeline)) {
        return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
    }

    record_index = timeline->record_count;
    record = &timeline->records[record_index];
    ZeroMemory(record, sizeof(*record));
    if (!copy_operation(
            record->operation,
            _countof(record->operation),
            event->operation
        )) {
        return COMTRACE_RPC_TIMELINE_INVALID_ARGUMENT;
    }

    record->process_id = event->process_id;
    record->thread_id = event->thread_id;
    record->role = get_role(event->operation);
    record->stop_process_id = event->process_id;
    record->stop_thread_id = event->thread_id;
    record->stop_timestamp = event->timestamp;
    record->has_stop = TRUE;
    record->ambiguous_match = ambiguous_match;
    if (ambiguous_match) {
        increment_count(&timeline->ambiguous_stops);
    }
    record->has_status = event->has_status;
    record->status = event->status;
    record->status_is_failure = event->has_status && event->status != 0U;
    copy_event_metadata(record, event);
    ++timeline->record_count;
    increment_count(&timeline->unmatched_stops);
    if (event->activity_ids == NULL ||
        !event->activity_ids->has_activity_id) {
        increment_count(&timeline->missing_activity_ids);
    }

    return COMTRACE_RPC_TIMELINE_SUCCESS;
}

static COMTRACE_RPC_CORRELATION_TYPE get_cross_call_match(
    const COMTRACE_RPC_TIMELINE_RECORD *left,
    const COMTRACE_RPC_TIMELINE_RECORD *right
)
{
    if (!left->has_activity_id || !right->has_activity_id ||
        !left->has_interface_uuid || !right->has_interface_uuid ||
        !left->has_procedure_number || !right->has_procedure_number ||
        memcmp(&left->interface_uuid, &right->interface_uuid, sizeof(GUID)) != 0 ||
        left->procedure_number != right->procedure_number) {
        return COMTRACE_RPC_CORRELATION_NONE;
    }

    if (memcmp(&left->activity_id, &right->activity_id, sizeof(GUID)) == 0) {
        return COMTRACE_RPC_CORRELATION_ACTIVITY_ID;
    }

    if ((left->has_related_activity_id &&
         memcmp(&left->related_activity_id, &right->activity_id, sizeof(GUID)) == 0) ||
        (right->has_related_activity_id &&
         memcmp(&right->related_activity_id, &left->activity_id, sizeof(GUID)) == 0)) {
        return COMTRACE_RPC_CORRELATION_RELATED_ACTIVITY_ID;
    }

    return COMTRACE_RPC_CORRELATION_NONE;
}

typedef struct {
    GUID interface_uuid;
    ULONG procedure_number;
    GUID activity_id;
    COMTRACE_RPC_ROLE role;
    size_t record_index;
} COMTRACE_RPC_CALL_LOOKUP_KEY;

static int compare_rpc_call_lookup_group(
    const COMTRACE_RPC_CALL_LOOKUP_KEY *left,
    const COMTRACE_RPC_CALL_LOOKUP_KEY *right
)
{
    int result = memcmp(
        &left->interface_uuid,
        &right->interface_uuid,
        sizeof(left->interface_uuid)
    );

    if (result != 0) {
        return result;
    }
    if (left->procedure_number < right->procedure_number) {
        return -1;
    }
    if (left->procedure_number > right->procedure_number) {
        return 1;
    }

    result = memcmp(
        &left->activity_id,
        &right->activity_id,
        sizeof(left->activity_id)
    );
    if (result != 0) {
        return result;
    }
    if (left->role < right->role) {
        return -1;
    }
    if (left->role > right->role) {
        return 1;
    }

    return 0;
}

static int compare_rpc_call_lookup_keys(
    const void *left_value,
    const void *right_value
)
{
    const COMTRACE_RPC_CALL_LOOKUP_KEY *left =
        (const COMTRACE_RPC_CALL_LOOKUP_KEY *)left_value;
    const COMTRACE_RPC_CALL_LOOKUP_KEY *right =
        (const COMTRACE_RPC_CALL_LOOKUP_KEY *)right_value;
    int result = compare_rpc_call_lookup_group(left, right);

    if (result != 0) {
        return result;
    }
    if (left->record_index < right->record_index) {
        return -1;
    }
    if (left->record_index > right->record_index) {
        return 1;
    }

    return 0;
}

static void find_rpc_call_lookup_range(
    const COMTRACE_RPC_CALL_LOOKUP_KEY *keys,
    size_t key_count,
    const GUID *interface_uuid,
    ULONG procedure_number,
    const GUID *activity_id,
    COMTRACE_RPC_ROLE role,
    size_t *range_start,
    size_t *range_end
)
{
    COMTRACE_RPC_CALL_LOOKUP_KEY search_key;
    size_t low = 0U;
    size_t high = key_count;

    ZeroMemory(&search_key, sizeof(search_key));
    search_key.interface_uuid = *interface_uuid;
    search_key.procedure_number = procedure_number;
    search_key.activity_id = *activity_id;
    search_key.role = role;

    while (low < high) {
        size_t middle = low + (high - low) / 2U;

        if (compare_rpc_call_lookup_group(&keys[middle], &search_key) < 0) {
            low = middle + 1U;
        } else {
            high = middle;
        }
    }
    *range_start = low;

    high = key_count;
    while (low < high) {
        size_t middle = low + (high - low) / 2U;

        if (compare_rpc_call_lookup_group(&keys[middle], &search_key) <= 0) {
            low = middle + 1U;
        } else {
            high = middle;
        }
    }
    *range_end = low;
}

static void add_rpc_call_candidates_from_index(
    const COMTRACE_RPC_CALL_LOOKUP_KEY *keys,
    size_t key_count,
    const COMTRACE_RPC_TIMELINE *timeline,
    const COMTRACE_RPC_TIMELINE_RECORD *record,
    const GUID *activity_id,
    COMTRACE_RPC_ROLE target_role,
    size_t *candidate_marks,
    size_t mark_value,
    size_t *candidate_count,
    size_t *candidate_index
)
{
    size_t range_start;
    size_t range_end;
    size_t position;

    if (*candidate_count > 1U) {
        return;
    }

    find_rpc_call_lookup_range(
        keys,
        key_count,
        &record->interface_uuid,
        record->procedure_number,
        activity_id,
        target_role,
        &range_start,
        &range_end
    );

    for (position = range_start; position < range_end; ++position) {
        size_t record_index = keys[position].record_index;

        if (candidate_marks[record_index] == mark_value) {
            continue;
        }
        candidate_marks[record_index] = mark_value;

        if (get_cross_call_match(
                record,
                &timeline->records[record_index]
            ) == COMTRACE_RPC_CORRELATION_NONE) {
            continue;
        }

        if (*candidate_count == 0U) {
            *candidate_index = record_index;
        }
        ++(*candidate_count);
        if (*candidate_count > 1U) {
            return;
        }
    }
}

static size_t count_rpc_call_candidates(
    const COMTRACE_RPC_CALL_LOOKUP_KEY *primary_keys,
    size_t primary_key_count,
    const COMTRACE_RPC_CALL_LOOKUP_KEY *related_keys,
    size_t related_key_count,
    const COMTRACE_RPC_TIMELINE *timeline,
    const COMTRACE_RPC_TIMELINE_RECORD *record,
    COMTRACE_RPC_ROLE target_role,
    size_t *candidate_marks,
    size_t mark_value,
    size_t *candidate_index
)
{
    size_t candidate_count = 0U;

    add_rpc_call_candidates_from_index(
        primary_keys,
        primary_key_count,
        timeline,
        record,
        &record->activity_id,
        target_role,
        candidate_marks,
        mark_value,
        &candidate_count,
        candidate_index
    );

    if (record->has_related_activity_id) {
        add_rpc_call_candidates_from_index(
            primary_keys,
            primary_key_count,
            timeline,
            record,
            &record->related_activity_id,
            target_role,
            candidate_marks,
            mark_value,
            &candidate_count,
            candidate_index
        );
    }

    add_rpc_call_candidates_from_index(
        related_keys,
        related_key_count,
        timeline,
        record,
        &record->activity_id,
        target_role,
        candidate_marks,
        mark_value,
        &candidate_count,
        candidate_index
    );

    return candidate_count;
}



typedef struct {
    size_t record_index;
    ULONGLONG start_timestamp;
    ULONGLONG stop_timestamp;
    size_t stop_rank;
    size_t candidate_record_index;
    size_t candidate_count;
} RPC_TIME_INTERVAL;

typedef struct {
    GUID interface_uuid;
    ULONG procedure_number;
    const wchar_t *endpoint;
    const wchar_t *protocol;
    COMTRACE_RPC_ROLE role;
    ULONGLONG start_timestamp;
    size_t record_index;
} RPC_TIME_GROUP_KEY;

static int compare_ulonglong_values(const void *left_value, const void *right_value)
{
    ULONGLONG left;
    ULONGLONG right;
    CopyMemory(&left, left_value, sizeof(left));
    CopyMemory(&right, right_value, sizeof(right));
    return left < right ? -1 : (left > right ? 1 : 0);
}

static int compare_rpc_time_interval_start_ascending(
    const void *left_value,
    const void *right_value
)
{
    const RPC_TIME_INTERVAL *left = (const RPC_TIME_INTERVAL *)left_value;
    const RPC_TIME_INTERVAL *right = (const RPC_TIME_INTERVAL *)right_value;
    if (left->start_timestamp != right->start_timestamp) {
        return left->start_timestamp < right->start_timestamp ? -1 : 1;
    }
    return left->record_index < right->record_index ? -1 :
        (left->record_index > right->record_index ? 1 : 0);
}

static int compare_rpc_time_interval_start_descending(
    const void *left_value,
    const void *right_value
)
{
    return -compare_rpc_time_interval_start_ascending(left_value, right_value);
}

static size_t lower_bound_ulonglong(
    const ULONGLONG *values,
    size_t count,
    ULONGLONG value
)
{
    size_t low = 0U;
    size_t high = count;
    while (low < high) {
        size_t middle = low + (high - low) / 2U;
        if (values[middle] < value) {
            low = middle + 1U;
        } else {
            high = middle;
        }
    }
    return low;
}

static size_t upper_bound_ulonglong(
    const ULONGLONG *values,
    size_t count,
    ULONGLONG value
)
{
    size_t low = 0U;
    size_t high = count;
    while (low < high) {
        size_t middle = low + (high - low) / 2U;
        if (values[middle] <= value) {
            low = middle + 1U;
        } else {
            high = middle;
        }
    }
    return low;
}

static void rpc_fenwick_add(size_t *tree, size_t count, size_t zero_based_index)
{
    size_t index = zero_based_index + 1U;
    while (index <= count) {
        ++tree[index];
        index += index & (~index + 1U);
    }
}

static size_t rpc_fenwick_prefix_sum(const size_t *tree, size_t count)
{
    size_t sum = 0U;
    while (count != 0U) {
        sum += tree[count];
        count -= count & (~count + 1U);
    }
    return sum;
}

static size_t rpc_fenwick_find_by_order(
    const size_t *tree,
    size_t count,
    size_t order
)
{
    size_t index = 0U;
    size_t bit = 1U;
    size_t accumulated = 0U;
    while (bit <= count / 2U) {
        bit <<= 1U;
    }
    while (bit != 0U) {
        size_t next = index + bit;
        if (next <= count && accumulated + tree[next] < order) {
            index = next;
            accumulated += tree[next];
        }
        bit >>= 1U;
    }
    return index;
}

static COMTRACE_RPC_TIMELINE_STATUS find_unique_interval_candidates(
    RPC_TIME_INTERVAL *containers,
    size_t container_count,
    RPC_TIME_INTERVAL *contained,
    size_t contained_count,
    BOOL container_contains_contained
)
{
    ULONGLONG *stop_values = NULL;
    size_t *tree = NULL;
    size_t *point_counts = NULL;
    size_t *point_records = NULL;
    size_t unique_stop_count = 0U;
    size_t index;
    size_t position = 0U;

    if (container_count == 0U || contained_count == 0U) {
        return COMTRACE_RPC_TIMELINE_SUCCESS;
    }
    if (contained_count > (size_t)-1 / sizeof(*stop_values) ||
        contained_count == (size_t)-1 ||
        contained_count + 1U > (size_t)-1 / sizeof(*tree)) {
        return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
    }

    stop_values = (ULONGLONG *)malloc(contained_count * sizeof(*stop_values));
    tree = (size_t *)calloc(contained_count + 1U, sizeof(*tree));
    point_counts = (size_t *)calloc(contained_count, sizeof(*point_counts));
    point_records = (size_t *)malloc(contained_count * sizeof(*point_records));
    if (stop_values == NULL || tree == NULL ||
        point_counts == NULL || point_records == NULL) {
        free(stop_values);
        free(tree);
        free(point_counts);
        free(point_records);
        return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
    }

    for (index = 0U; index < contained_count; ++index) {
        stop_values[index] = contained[index].stop_timestamp;
        point_records[index] = (size_t)-1;
    }
    for (index = 0U; index < container_count; ++index) {
        containers[index].candidate_record_index = (size_t)-1;
        containers[index].candidate_count = 0U;
    }

    qsort(stop_values, contained_count, sizeof(*stop_values), compare_ulonglong_values);
    for (index = 0U; index < contained_count; ++index) {
        if (unique_stop_count == 0U ||
            stop_values[index] != stop_values[unique_stop_count - 1U]) {
            stop_values[unique_stop_count++] = stop_values[index];
        }
    }
    for (index = 0U; index < contained_count; ++index) {
        contained[index].stop_rank = lower_bound_ulonglong(
            stop_values, unique_stop_count, contained[index].stop_timestamp);
    }

    if (container_contains_contained) {
        qsort(containers, container_count, sizeof(*containers),
            compare_rpc_time_interval_start_descending);
        qsort(contained, contained_count, sizeof(*contained),
            compare_rpc_time_interval_start_descending);
    } else {
        qsort(containers, container_count, sizeof(*containers),
            compare_rpc_time_interval_start_ascending);
        qsort(contained, contained_count, sizeof(*contained),
            compare_rpc_time_interval_start_ascending);
    }

    for (index = 0U; index < container_count; ++index) {
        RPC_TIME_INTERVAL *container = &containers[index];
        size_t matching_count;
        size_t selected_rank;

        if (container_contains_contained) {
            while (position < contained_count &&
                contained[position].start_timestamp >= container->start_timestamp) {
                size_t rank = contained[position].stop_rank;
                if (point_counts[rank] == 0U) {
                    point_records[rank] = contained[position].record_index;
                } else {
                    point_records[rank] = (size_t)-1;
                }
                ++point_counts[rank];
                rpc_fenwick_add(tree, unique_stop_count, rank);
                ++position;
            }
            matching_count = rpc_fenwick_prefix_sum(
                tree,
                upper_bound_ulonglong(stop_values, unique_stop_count,
                    container->stop_timestamp));
            if (matching_count == 1U) {
                selected_rank = rpc_fenwick_find_by_order(
                    tree, unique_stop_count, 1U);
                if (selected_rank < unique_stop_count) {
                    container->candidate_record_index = point_records[selected_rank];
                    container->candidate_count = 1U;
                }
            } else if (matching_count > 1U) {
                container->candidate_count = 2U;
            }
        } else {
            while (position < contained_count &&
                contained[position].start_timestamp <= container->start_timestamp) {
                size_t rank = contained[position].stop_rank;
                if (point_counts[rank] == 0U) {
                    point_records[rank] = contained[position].record_index;
                } else {
                    point_records[rank] = (size_t)-1;
                }
                ++point_counts[rank];
                rpc_fenwick_add(tree, unique_stop_count, rank);
                ++position;
            }
            {
                size_t first_matching_rank = lower_bound_ulonglong(
                    stop_values, unique_stop_count, container->stop_timestamp);
                size_t total = rpc_fenwick_prefix_sum(tree, unique_stop_count);
                size_t before = rpc_fenwick_prefix_sum(tree, first_matching_rank);
                matching_count = total - before;
                if (matching_count == 1U) {
                    selected_rank = rpc_fenwick_find_by_order(
                        tree, unique_stop_count, before + 1U);
                    if (selected_rank < unique_stop_count) {
                        container->candidate_record_index = point_records[selected_rank];
                        container->candidate_count = 1U;
                    }
                } else if (matching_count > 1U) {
                    container->candidate_count = 2U;
                }
            }
        }
    }

    free(stop_values);
    free(tree);
    free(point_counts);
    free(point_records);
    return COMTRACE_RPC_TIMELINE_SUCCESS;
}

static int compare_rpc_time_group_signature(
    const RPC_TIME_GROUP_KEY *left,
    const RPC_TIME_GROUP_KEY *right
)
{
    int result = memcmp(&left->interface_uuid, &right->interface_uuid, sizeof(GUID));
    if (result != 0) {
        return result;
    }
    if (left->procedure_number != right->procedure_number) {
        return left->procedure_number < right->procedure_number ? -1 : 1;
    }
    result = _wcsicmp(left->endpoint, right->endpoint);
    if (result != 0) {
        return result;
    }
    return _wcsicmp(
        left->protocol != NULL ? left->protocol : L"",
        right->protocol != NULL ? right->protocol : L"");
}

static int compare_rpc_time_group_keys(const void *left_value, const void *right_value)
{
    const RPC_TIME_GROUP_KEY *left = (const RPC_TIME_GROUP_KEY *)left_value;
    const RPC_TIME_GROUP_KEY *right = (const RPC_TIME_GROUP_KEY *)right_value;
    int result = compare_rpc_time_group_signature(left, right);
    if (result != 0) {
        return result;
    }
    if (left->role != right->role) {
        return left->role < right->role ? -1 : 1;
    }
    if (left->start_timestamp != right->start_timestamp) {
        return left->start_timestamp < right->start_timestamp ? -1 : 1;
    }
    return left->record_index < right->record_index ? -1 :
        (left->record_index > right->record_index ? 1 : 0);
}

static COMTRACE_RPC_TIMELINE_STATUS correlate_endpoint_time_calls(
    COMTRACE_RPC_TIMELINE *timeline
)
{
    RPC_TIME_GROUP_KEY *keys = NULL;
    size_t *server_positions = NULL;
    size_t key_count = 0U;
    size_t index;
    size_t group_start;

    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record = &timeline->records[index];
        if (!record->has_correlated_record &&
            record->has_start && record->has_stop &&
            !record->invalid_duration_order &&
            record->start_timestamp <= record->stop_timestamp &&
            record->has_interface_uuid && record->has_procedure_number &&
            record->endpoint[0] != L'\0' &&
            (record->role == COMTRACE_RPC_ROLE_CLIENT ||
             record->role == COMTRACE_RPC_ROLE_SERVER)) {
            ++key_count;
        }
    }
    if (key_count == 0U) {
        return COMTRACE_RPC_TIMELINE_SUCCESS;
    }
    if (key_count > (size_t)-1 / sizeof(*keys) ||
        timeline->record_count > (size_t)-1 / sizeof(*server_positions)) {
        return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
    }

    keys = (RPC_TIME_GROUP_KEY *)malloc(key_count * sizeof(*keys));
    server_positions = (size_t *)malloc(
        timeline->record_count * sizeof(*server_positions));
    if (keys == NULL || server_positions == NULL) {
        free(keys);
        free(server_positions);
        return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
    }
    for (index = 0U; index < timeline->record_count; ++index) {
        server_positions[index] = (size_t)-1;
    }

    key_count = 0U;
    for (index = 0U; index < timeline->record_count; ++index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record = &timeline->records[index];
        RPC_TIME_GROUP_KEY *key;
        if (record->has_correlated_record ||
            !record->has_start || !record->has_stop ||
            record->invalid_duration_order ||
            record->start_timestamp > record->stop_timestamp ||
            !record->has_interface_uuid || !record->has_procedure_number ||
            record->endpoint[0] == L'\0' ||
            (record->role != COMTRACE_RPC_ROLE_CLIENT &&
             record->role != COMTRACE_RPC_ROLE_SERVER)) {
            continue;
        }
        key = &keys[key_count++];
        key->interface_uuid = record->interface_uuid;
        key->procedure_number = record->procedure_number;
        key->endpoint = record->endpoint;
        key->protocol = record->protocol;
        key->role = record->role;
        key->start_timestamp = record->start_timestamp;
        key->record_index = index;
    }

    qsort(keys, key_count, sizeof(*keys), compare_rpc_time_group_keys);
    group_start = 0U;
    while (group_start < key_count) {
        size_t group_end = group_start + 1U;
        size_t client_count = 0U;
        size_t server_count = 0U;
        size_t client_position = 0U;
        size_t server_position = 0U;
        RPC_TIME_INTERVAL *clients;
        RPC_TIME_INTERVAL *servers;
        COMTRACE_RPC_TIMELINE_STATUS status;

        while (group_end < key_count &&
            compare_rpc_time_group_signature(&keys[group_start], &keys[group_end]) == 0) {
            ++group_end;
        }
        for (index = group_start; index < group_end; ++index) {
            if (keys[index].role == COMTRACE_RPC_ROLE_CLIENT) {
                ++client_count;
            } else if (keys[index].role == COMTRACE_RPC_ROLE_SERVER) {
                ++server_count;
            }
        }
        if (client_count == 0U || server_count == 0U) {
            group_start = group_end;
            continue;
        }
        if (client_count > (size_t)-1 / sizeof(*clients) ||
            server_count > (size_t)-1 / sizeof(*servers)) {
            free(keys);
            free(server_positions);
            return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
        }

        clients = (RPC_TIME_INTERVAL *)calloc(client_count, sizeof(*clients));
        servers = (RPC_TIME_INTERVAL *)calloc(server_count, sizeof(*servers));
        if (clients == NULL || servers == NULL) {
            free(clients);
            free(servers);
            free(keys);
            free(server_positions);
            return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
        }
        for (index = group_start; index < group_end; ++index) {
            const RPC_TIME_GROUP_KEY *key = &keys[index];
            const COMTRACE_RPC_TIMELINE_RECORD *record =
                &timeline->records[key->record_index];
            RPC_TIME_INTERVAL *interval =
                key->role == COMTRACE_RPC_ROLE_CLIENT
                    ? &clients[client_position++]
                    : &servers[server_position++];
            interval->record_index = key->record_index;
            interval->start_timestamp = record->start_timestamp;
            interval->stop_timestamp = record->stop_timestamp;
            interval->candidate_record_index = (size_t)-1;
        }

        status = find_unique_interval_candidates(
            clients, client_count, servers, server_count, TRUE);
        if (status == COMTRACE_RPC_TIMELINE_SUCCESS) {
            status = find_unique_interval_candidates(
                servers, server_count, clients, client_count, FALSE);
        }
        if (status != COMTRACE_RPC_TIMELINE_SUCCESS) {
            free(clients);
            free(servers);
            free(keys);
            free(server_positions);
            return status;
        }

        for (index = 0U; index < server_count; ++index) {
            server_positions[servers[index].record_index] = index;
        }
        for (index = 0U; index < client_count; ++index) {
            RPC_TIME_INTERVAL *client_interval = &clients[index];
            COMTRACE_RPC_TIMELINE_RECORD *client_record =
                &timeline->records[client_interval->record_index];
            size_t server_position;

            if (client_interval->candidate_count > 1U) {
                increment_count(&timeline->ambiguous_client_server_calls);
                continue;
            }
            if (client_interval->candidate_count != 1U ||
                client_interval->candidate_record_index >= timeline->record_count) {
                continue;
            }
            server_position = server_positions[client_interval->candidate_record_index];
            if (server_position == (size_t)-1 || server_position >= server_count) {
                continue;
            }
            if (servers[server_position].candidate_count > 1U) {
                increment_count(&timeline->ambiguous_client_server_calls);
                continue;
            }
            if (servers[server_position].candidate_count != 1U ||
                servers[server_position].candidate_record_index !=
                    client_interval->record_index) {
                continue;
            }

            client_record->has_correlated_record = TRUE;
            client_record->correlated_record_index =
                client_interval->candidate_record_index;
            client_record->correlation_type = COMTRACE_RPC_CORRELATION_ENDPOINT_TIME;
            {
                COMTRACE_RPC_TIMELINE_RECORD *server_record =
                    &timeline->records[client_interval->candidate_record_index];
                server_record->has_correlated_record = TRUE;
                server_record->correlated_record_index = client_interval->record_index;
                server_record->correlation_type = COMTRACE_RPC_CORRELATION_ENDPOINT_TIME;
            }
            increment_count(&timeline->correlated_client_server_calls);
        }
        free(clients);
        free(servers);
        group_start = group_end;
    }

    free(keys);
    free(server_positions);
    return COMTRACE_RPC_TIMELINE_SUCCESS;
}

COMTRACE_RPC_TIMELINE_STATUS comtrace_rpc_timeline_correlate_calls(COMTRACE_RPC_TIMELINE *timeline)COMTRACE_RPC_TIMELINE_STATUS comtrace_rpc_timeline_correlate_calls(COMTRACE_RPC_TIMELINE *timeline)
{
    COMTRACE_RPC_CALL_LOOKUP_KEY *primary_keys = NULL;
    COMTRACE_RPC_CALL_LOOKUP_KEY *related_keys = NULL;
    size_t *candidate_marks = NULL;
    size_t primary_key_count = 0U;
    size_t related_key_count = 0U;
    size_t primary_position = 0U;
    size_t related_position = 0U;
    size_t client_index;
    size_t record_index;
    size_t mark_value = 0U;

    if (timeline == NULL) {
        return COMTRACE_RPC_TIMELINE_INVALID_ARGUMENT;
    }

    timeline->correlated_client_server_calls = 0ULL;
    timeline->ambiguous_client_server_calls = 0ULL;
    for (record_index = 0U; record_index < timeline->record_count; ++record_index) {
        timeline->records[record_index].has_correlated_record = FALSE;
        timeline->records[record_index].correlated_record_index = 0U;
        timeline->records[record_index].correlation_type = COMTRACE_RPC_CORRELATION_NONE;

        if (!timeline->records[record_index].has_start ||
            !timeline->records[record_index].has_stop ||
            !timeline->records[record_index].has_activity_id ||
            !timeline->records[record_index].has_interface_uuid ||
            !timeline->records[record_index].has_procedure_number ||
            (timeline->records[record_index].role != COMTRACE_RPC_ROLE_CLIENT &&
             timeline->records[record_index].role != COMTRACE_RPC_ROLE_SERVER)) {
            continue;
        }

        ++primary_key_count;
        if (timeline->records[record_index].has_related_activity_id) {
            ++related_key_count;
        }
    }

    if (primary_key_count == 0U) {
        return correlate_endpoint_time_calls(timeline);
    }

    if (primary_key_count > (size_t)-1 / sizeof(*primary_keys) ||
        related_key_count > (size_t)-1 / sizeof(*related_keys) ||
        timeline->record_count > (size_t)-1 / sizeof(*candidate_marks)) {
        return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
    }

    primary_keys = (COMTRACE_RPC_CALL_LOOKUP_KEY *)malloc(
        primary_key_count * sizeof(*primary_keys)
    );
    if (related_key_count != 0U) {
        related_keys = (COMTRACE_RPC_CALL_LOOKUP_KEY *)malloc(
            related_key_count * sizeof(*related_keys)
        );
    }
    candidate_marks = (size_t *)calloc(
        timeline->record_count,
        sizeof(*candidate_marks)
    );

    if (primary_keys == NULL ||
        (related_key_count != 0U && related_keys == NULL) ||
        candidate_marks == NULL) {
        free(primary_keys);
        free(related_keys);
        free(candidate_marks);
        return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
    }

    for (record_index = 0U; record_index < timeline->record_count; ++record_index) {
        const COMTRACE_RPC_TIMELINE_RECORD *record =
            &timeline->records[record_index];
        COMTRACE_RPC_CALL_LOOKUP_KEY *key;

        if (!record->has_start ||
            !record->has_stop ||
            !record->has_activity_id ||
            !record->has_interface_uuid ||
            !record->has_procedure_number ||
            (record->role != COMTRACE_RPC_ROLE_CLIENT &&
             record->role != COMTRACE_RPC_ROLE_SERVER)) {
            continue;
        }

        key = &primary_keys[primary_position];
        key->interface_uuid = record->interface_uuid;
        key->procedure_number = record->procedure_number;
        key->activity_id = record->activity_id;
        key->role = record->role;
        key->record_index = record_index;
        ++primary_position;

        if (record->has_related_activity_id) {
            key = &related_keys[related_position];
            key->interface_uuid = record->interface_uuid;
            key->procedure_number = record->procedure_number;
            key->activity_id = record->related_activity_id;
            key->role = record->role;
            key->record_index = record_index;
            ++related_position;
        }
    }

    qsort(
        primary_keys,
        primary_key_count,
        sizeof(*primary_keys),
        compare_rpc_call_lookup_keys
    );
    if (related_key_count != 0U) {
        qsort(
            related_keys,
            related_key_count,
            sizeof(*related_keys),
            compare_rpc_call_lookup_keys
        );
    }

    for (client_index = 0U; client_index < timeline->record_count; ++client_index) {
        COMTRACE_RPC_TIMELINE_RECORD *client = &timeline->records[client_index];
        size_t candidate_server = 0U;
        size_t candidate_count;
        size_t candidate_client = 0U;
        size_t reverse_count;
        COMTRACE_RPC_TIMELINE_RECORD *server;

        if (client->role != COMTRACE_RPC_ROLE_CLIENT ||
            !client->has_start ||
            !client->has_stop ||
            !client->has_activity_id ||
            !client->has_interface_uuid ||
            !client->has_procedure_number) {
            continue;
        }

        ++mark_value;
        candidate_count = count_rpc_call_candidates(
            primary_keys,
            primary_key_count,
            related_keys,
            related_key_count,
            timeline,
            client,
            COMTRACE_RPC_ROLE_SERVER,
            candidate_marks,
            mark_value,
            &candidate_server
        );

        if (candidate_count > 1U) {
            increment_count(&timeline->ambiguous_client_server_calls);
            continue;
        }
        if (candidate_count != 1U) {
            continue;
        }

        server = &timeline->records[candidate_server];
        ++mark_value;
        reverse_count = count_rpc_call_candidates(
            primary_keys,
            primary_key_count,
            related_keys,
            related_key_count,
            timeline,
            server,
            COMTRACE_RPC_ROLE_CLIENT,
            candidate_marks,
            mark_value,
            &candidate_client
        );

        if (reverse_count != 1U || server->has_correlated_record) {
            increment_count(&timeline->ambiguous_client_server_calls);
            continue;
        }

        client->has_correlated_record = TRUE;
        client->correlated_record_index = candidate_server;
        client->correlation_type = get_cross_call_match(client, server);
        server->has_correlated_record = TRUE;
        server->correlated_record_index = client_index;
        server->correlation_type = client->correlation_type;
        increment_count(&timeline->correlated_client_server_calls);
    }

    {
        COMTRACE_RPC_TIMELINE_STATUS temporal_status =
            correlate_endpoint_time_calls(timeline);
        if (temporal_status != COMTRACE_RPC_TIMELINE_SUCCESS) {
            free(primary_keys);
            free(related_keys);
            free(candidate_marks);
            return temporal_status;
        }
    }

    free(primary_keys);
    free(related_keys);
    free(candidate_marks);
    return COMTRACE_RPC_TIMELINE_SUCCESS;
}

typedef struct {
    GUID activity_id;
    GUID interface_uuid;
    size_t record_index;
} COMTRACE_RPC_COM_LINK_KEY;

static int compare_rpc_com_link_keys(
    const void *left_value,
    const void *right_value
)
{
    const COMTRACE_RPC_COM_LINK_KEY *left =
        (const COMTRACE_RPC_COM_LINK_KEY *)left_value;
    const COMTRACE_RPC_COM_LINK_KEY *right =
        (const COMTRACE_RPC_COM_LINK_KEY *)right_value;
    int result = memcmp(
        &left->activity_id,
        &right->activity_id,
        sizeof(left->activity_id)
    );

    if (result != 0) {
        return result;
    }

    return memcmp(
        &left->interface_uuid,
        &right->interface_uuid,
        sizeof(left->interface_uuid)
    );
}

COMTRACE_RPC_TIMELINE_STATUS comtrace_rpc_timeline_link_com_operations(
    COMTRACE_RPC_TIMELINE *rpc_timeline,
    const COMTRACE_TIMELINE *com_timeline
)
{
    COMTRACE_RPC_COM_LINK_KEY *keys;
    size_t key_count = 0U;
    size_t key_position = 0U;
    size_t rpc_index;
    size_t com_index;

    if (rpc_timeline == NULL || com_timeline == NULL) {
        return COMTRACE_RPC_TIMELINE_INVALID_ARGUMENT;
    }

    for (rpc_index = 0U; rpc_index < rpc_timeline->record_count; ++rpc_index) {
        COMTRACE_RPC_TIMELINE_RECORD *record = &rpc_timeline->records[rpc_index];
        record->has_com_operation = FALSE;
        record->com_operation_index = 0U;
        record->com_operation_match_ambiguous = FALSE;
    }

    for (com_index = 0U; com_index < com_timeline->record_count; ++com_index) {
        const COMTRACE_TIMELINE_RECORD *record = &com_timeline->records[com_index];

        if (record->has_start &&
            record->has_activity_ids &&
            record->activity_ids.has_activity_id &&
            record->has_object_identity &&
            record->object_identity.has_iid) {
            ++key_count;
        }
    }

    if (key_count == 0U) {
        return COMTRACE_RPC_TIMELINE_SUCCESS;
    }

    if (key_count > (size_t)-1 / sizeof(*keys)) {
        return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
    }

    keys = (COMTRACE_RPC_COM_LINK_KEY *)malloc(key_count * sizeof(*keys));
    if (keys == NULL) {
        return COMTRACE_RPC_TIMELINE_ALLOCATION_FAILED;
    }

    for (com_index = 0U; com_index < com_timeline->record_count; ++com_index) {
        const COMTRACE_TIMELINE_RECORD *record = &com_timeline->records[com_index];

        if (!record->has_start ||
            !record->has_activity_ids ||
            !record->activity_ids.has_activity_id ||
            !record->has_object_identity ||
            !record->object_identity.has_iid) {
            continue;
        }

        keys[key_position].activity_id = record->activity_ids.activity_id;
        keys[key_position].interface_uuid = record->object_identity.iid;
        keys[key_position].record_index = com_index;
        ++key_position;
    }

    qsort(keys, key_count, sizeof(*keys), compare_rpc_com_link_keys);

    for (rpc_index = 0U; rpc_index < rpc_timeline->record_count; ++rpc_index) {
        COMTRACE_RPC_TIMELINE_RECORD *rpc_record =
            &rpc_timeline->records[rpc_index];
        COMTRACE_RPC_COM_LINK_KEY search_key;
        size_t low = 0U;
        size_t high = key_count;

        if (!rpc_record->has_start ||
            !rpc_record->has_activity_id ||
            !rpc_record->has_interface_uuid) {
            continue;
        }

        search_key.activity_id = rpc_record->activity_id;
        search_key.interface_uuid = rpc_record->interface_uuid;
        search_key.record_index = 0U;

        while (low < high) {
            size_t middle = low + (high - low) / 2U;

            if (compare_rpc_com_link_keys(&keys[middle], &search_key) < 0) {
                low = middle + 1U;
            } else {
                high = middle;
            }
        }

        if (low == key_count ||
            compare_rpc_com_link_keys(&keys[low], &search_key) != 0) {
            continue;
        }

        if (low + 1U < key_count &&
            compare_rpc_com_link_keys(&keys[low], &keys[low + 1U]) == 0) {
            rpc_record->com_operation_match_ambiguous = TRUE;
        } else {
            rpc_record->has_com_operation = TRUE;
            rpc_record->com_operation_index = keys[low].record_index;
        }
    }

    free(keys);
    return COMTRACE_RPC_TIMELINE_SUCCESS;
}

size_t comtrace_rpc_timeline_count(const COMTRACE_RPC_TIMELINE *timeline)
{
    return timeline == NULL ? 0U : timeline->record_count;
}

size_t comtrace_rpc_timeline_pending_count(const COMTRACE_RPC_TIMELINE *timeline)
{
    return timeline == NULL ? 0U : timeline->pending_count;
}

const COMTRACE_RPC_TIMELINE_RECORD *comtrace_rpc_timeline_get(
    const COMTRACE_RPC_TIMELINE *timeline,
    size_t index
)
{
    if (timeline == NULL || index >= timeline->record_count) {
        return NULL;
    }

    return &timeline->records[index];
}
