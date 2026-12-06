#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "etl_inspect_internal.h"
#include "com_identity.h"
#include "com_event.h"
#include "process_lifecycle.h"
#include "com_lifetime_analysis.h"
#include "relationship_graph.h"

void comtrace_etl_add_lifetime_analysis_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
)
{
    wchar_t trace_event_name[128];
    const wchar_t *event_name = NULL;
    COMTRACE_LIFETIME_EVENT event;
    COMTRACE_LIFETIME_STATUS status;
    COMTRACE_IDENTITY_STATUS instrumentation_status;
    COMTRACE_ACTIVITY_IDS activity_ids;
    ULONGLONG process_generation = 0ULL;
    ULONG reference_count = 0U;

    if (context == NULL ||
        event_record == NULL ||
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

    ZeroMemory(&event, sizeof(event));
    ZeroMemory(&activity_ids, sizeof(activity_ids));
    if (wcscmp(event_name, L"ComObjectCreated") == 0) {
        event.type = COMTRACE_LIFETIME_EVENT_CREATED;
    } else if (wcscmp(event_name, L"ComAddRef") == 0) {
        event.type = COMTRACE_LIFETIME_EVENT_ADD_REF;
    } else if (wcscmp(event_name, L"ComRelease") == 0) {
        event.type = COMTRACE_LIFETIME_EVENT_RELEASE;
    } else if (wcscmp(event_name, L"ComObjectDestroyed") == 0) {
        event.type = COMTRACE_LIFETIME_EVENT_DESTROYED;
    } else if (wcscmp(event_name, L"ComObjectNativeIdentityBound") == 0) {
        event.type = COMTRACE_LIFETIME_EVENT_NATIVE_IDENTITY_BOUND;
    } else {
        return;
    }

    event.process_id = event_record->EventHeader.ProcessId;
    event.thread_id = event_record->EventHeader.ThreadId;
    event.timestamp =
        (ULONGLONG)event_record->EventHeader.TimeStamp.QuadPart;

    instrumentation_status = comtrace_extract_guid_property(
        event_record,
        L"InstrumentationId",
        &event.instrumentation_id
    );
    if (instrumentation_status == COMTRACE_IDENTITY_SUCCESS) {
        GUID empty_instrumentation_id = {0};
        if (memcmp(&event.instrumentation_id,
                   &empty_instrumentation_id,
                   sizeof(GUID)) == 0) {
            if (context->lifetime_decode_failures != ULLONG_MAX) {
                ++context->lifetime_decode_failures;
            }
            return;
        }
        event.has_instrumentation_id = TRUE;
    } else if (instrumentation_status != COMTRACE_IDENTITY_PROPERTY_NOT_FOUND) {
        if (context->lifetime_decode_failures != ULLONG_MAX) {
            ++context->lifetime_decode_failures;
        }
        return;
    }

    if (comtrace_extract_activity_ids(event_record, &activity_ids) ==
        COMTRACE_IDENTITY_SUCCESS) {
        event.has_activity_id = activity_ids.has_activity_id;
        event.activity_id = activity_ids.activity_id;
        event.has_related_activity_id = activity_ids.has_related_activity_id;
        event.related_activity_id = activity_ids.related_activity_id;
    }

    if (event.process_id == 0U ||
        comtrace_extract_uint64_property(
            event_record,
            L"ObjectInstanceId",
            &event.object_instance_id
        ) != COMTRACE_IDENTITY_SUCCESS ||
        event.object_instance_id == 0ULL) {
        if (context->lifetime_decode_failures != ULLONG_MAX) {
            ++context->lifetime_decode_failures;
        }
        return;
    }

    if (comtrace_process_lifecycle_resolve_generation(
            &context->process_lifecycle,
            event.process_id,
            (LONGLONG)event.timestamp,
            &process_generation
        )) {
        event.process_generation = process_generation;
        event.has_process_generation = TRUE;
    }

    if (comtrace_extract_guid_property(
            event_record,
            L"InterfaceId",
            &event.interface_id
        ) == COMTRACE_IDENTITY_SUCCESS) {
        event.has_interface_id = TRUE;
    }

    if (event.type == COMTRACE_LIFETIME_EVENT_CREATED &&
        comtrace_extract_guid_property(
            event_record,
            L"ClassId",
            &event.class_id
        ) == COMTRACE_IDENTITY_SUCCESS) {
        event.has_class_id = TRUE;
    }

    if (event.type == COMTRACE_LIFETIME_EVENT_NATIVE_IDENTITY_BOUND) {
        GUID empty_ipid = {0};

        if (comtrace_extract_uint64_property(
                event_record,
                L"NativeObjectId",
                &event.native_object_id
            ) != COMTRACE_IDENTITY_SUCCESS ||
            event.native_object_id == 0ULL ||
            !event.has_interface_id) {
            if (context->lifetime_decode_failures != ULLONG_MAX) {
                ++context->lifetime_decode_failures;
            }
            return;
        }
        event.has_native_object_id = TRUE;

        if (comtrace_extract_guid_property(
                event_record,
                L"Ipid",
                &event.native_ipid
            ) == COMTRACE_IDENTITY_SUCCESS &&
            memcmp(&event.native_ipid, &empty_ipid, sizeof(GUID)) != 0) {
            event.has_native_ipid = TRUE;
        }
    }

    if (event.type == COMTRACE_LIFETIME_EVENT_CREATED &&
        comtrace_extract_uint32_property(
            event_record,
            L"InitialReferenceCount",
            &event.initial_reference_count
        ) == COMTRACE_IDENTITY_SUCCESS) {
        event.has_initial_reference_count = TRUE;
    }

    if ((event.type == COMTRACE_LIFETIME_EVENT_ADD_REF ||
         event.type == COMTRACE_LIFETIME_EVENT_RELEASE) &&
        comtrace_extract_uint32_property(
            event_record,
            L"ReferenceCountResult",
            &reference_count
        ) == COMTRACE_IDENTITY_SUCCESS) {
        event.reference_count_result = reference_count;
        event.has_reference_count_result = TRUE;
    }

    status = comtrace_lifetime_analysis_add_event(
        &context->lifetime_analysis,
        &event,
        NULL
    );
    if (status != COMTRACE_LIFETIME_SUCCESS) {
        context->lifetime_status = status;
    }
}

void comtrace_etl_add_lifetime_records_to_graph(
    ETL_INSPECT_CONTEXT *context
)
{
    size_t index;

    if (context == NULL) {
        return;
    }

    for (index = 0U;
         index < comtrace_lifetime_analysis_count(&context->lifetime_analysis);
         ++index) {
        const COMTRACE_LIFETIME_RECORD *record =
            comtrace_lifetime_analysis_get(&context->lifetime_analysis, index);

        if (record != NULL &&
            comtrace_relationship_graph_add_lifetime_record(
                &context->relationship_graph,
                record
            ) != COMTRACE_GRAPH_SUCCESS) {
            context->graph_status = COMTRACE_GRAPH_ALLOCATION_FAILED;
            return;
        }
    }
}

void comtrace_etl_print_lifetime_summary(
    const ETL_INSPECT_CONTEXT *context
)
{
    size_t index;
    size_t count;
    ULONGLONG created_objects = 0ULL;
    ULONGLONG destroyed_objects = 0ULL;
    ULONGLONG incomplete_objects = 0ULL;
    ULONGLONG zero_release_without_destroy = 0ULL;

    if (context == NULL) {
        return;
    }

    count = comtrace_lifetime_analysis_count(&context->lifetime_analysis);

    for (index = 0U; index < count; ++index) {
        const COMTRACE_LIFETIME_RECORD *record =
            comtrace_lifetime_analysis_get(&context->lifetime_analysis, index);

        if (record == NULL) {
            continue;
        }

        if (record->has_created) {
            ++created_objects;
            if (!record->has_destroyed) {
                ++incomplete_objects;
            }
        }
        if (record->has_destroyed) {
            ++destroyed_objects;
        }
        if (record->release_zero_results != 0ULL && !record->has_destroyed) {
            ++zero_release_without_destroy;
        }
    }

    wprintf(L"\nCOM object lifetime timeline summary\n");
    wprintf(L"Objects tracked: %llu\n", (unsigned long long)count);
    wprintf(L"Objects created: %llu\n", (unsigned long long)created_objects);
    wprintf(L"Objects with explicit destruction: %llu\n",
        (unsigned long long)destroyed_objects);
    wprintf(L"Created objects without destruction event: %llu\n",
        (unsigned long long)incomplete_objects);
    wprintf(L"AddRef events: %llu\n",
        (unsigned long long)context->lifetime_analysis.add_ref_events);
    wprintf(L"Release events: %llu\n",
        (unsigned long long)context->lifetime_analysis.release_events);
    wprintf(L"Release-zero observations without destruction event: %llu\n",
        (unsigned long long)zero_release_without_destroy);
    wprintf(L"Events without creation: %llu\n",
        (unsigned long long)context->lifetime_analysis.events_without_creation);
    wprintf(L"Events after destruction: %llu\n",
        (unsigned long long)context->lifetime_analysis.events_after_destruction);
    wprintf(L"Duplicate creation events: %llu\n",
        (unsigned long long)context->lifetime_analysis.duplicate_creations);
    wprintf(L"Destructions without creation: %llu\n",
        (unsigned long long)context->lifetime_analysis.destructions_without_creation);
    wprintf(L"Duplicate destruction events: %llu\n",
        (unsigned long long)context->lifetime_analysis.duplicate_destructions);
    wprintf(L"Lifetime event decode failures: %llu\n",
        (unsigned long long)context->lifetime_decode_failures);

    for (index = 0U; index < count && index < 100U; ++index) {
        const COMTRACE_LIFETIME_RECORD *record =
            comtrace_lifetime_analysis_get(&context->lifetime_analysis, index);

        if (record == NULL) {
            continue;
        }

        wprintf(
            L"  object pid=%lu generation=",
            (unsigned long)record->process_id
        );
        if (record->has_process_generation) {
            wprintf(L"%llu", (unsigned long long)record->process_generation);
        } else {
            wprintf(L"unknown");
        }
        if (record->has_instrumentation_id) {
            wprintf(L" instrumentation_id=");
            comtrace_etl_print_guid(&record->instrumentation_id);
        }
        wprintf(L" instance=0x%llx observations=%llu create=%ls destroy=%ls",
            (unsigned long long)record->object_instance_id,
            (unsigned long long)record->observation_count,
            record->has_created ? L"observed" : L"missing",
            record->has_destroyed ? L"observed" : L"missing");

        if (record->has_created) {
            wprintf(L" created_ticks=%llu",
                (unsigned long long)record->created_timestamp);
        }
        if (record->has_destroyed) {
            wprintf(L" destroyed_ticks=%llu",
                (unsigned long long)record->destroyed_timestamp);
            if (record->has_created &&
                record->destroyed_timestamp >= record->created_timestamp) {
                ULONGLONG duration =
                    record->destroyed_timestamp - record->created_timestamp;
                if (context->trace_frequency != 0ULL) {
                    double duration_ms =
                        1000.0 * (double)duration /
                        (double)context->trace_frequency;
                    wprintf(L" lifetime_ms=%.3f", duration_ms);
                } else {
                    wprintf(L" lifetime_ticks=%llu",
                        (unsigned long long)duration);
                }
            }
        }

        if (record->has_class_id) {
            wprintf(L" clsid=");
            comtrace_etl_print_guid(&record->class_id);
        }
        if (record->interface_id_count != 0U) {
            size_t interface_position;
            wprintf(L" iids=");
            for (interface_position = 0U;
                 interface_position < record->interface_id_count;
                 ++interface_position) {
                if (interface_position != 0U) {
                    wprintf(L",");
                }
                comtrace_etl_print_guid(&record->interface_ids[interface_position].interface_id);
            }
        } else if (record->has_interface_id) {
            wprintf(L" iid=");
            comtrace_etl_print_guid(&record->interface_id);
        }
        if (record->activity_id_count != 0U) {
            size_t activity_position;
            size_t activity_display_count = record->activity_id_count > 2U
                ? 2U
                : record->activity_id_count;
            wprintf(L" activity_bindings=%llu",
                (unsigned long long)record->activity_id_count);
            for (activity_position = 0U;
                 activity_position < activity_display_count;
                 ++activity_position) {
                const COMTRACE_LIFETIME_ACTIVITY_ID *activity =
                    &record->activity_ids[activity_position];
                if (activity->has_activity_id) {
                    wprintf(L" activity_id=");
                    comtrace_etl_print_guid(&activity->activity_id);
                }
                if (activity->has_related_activity_id) {
                    wprintf(L" related_activity_id=");
                    comtrace_etl_print_guid(&activity->related_activity_id);
                }
            }
        }
        if (record->has_native_object_id) {
            wprintf(L" native_oid=0x%llx",
                (unsigned long long)record->native_object_id);
        }
        if (record->has_native_ipid) {
            wprintf(L" native_ipid=");
            comtrace_etl_print_guid(&record->native_ipid);
        }
        if (record->native_identity_count > 1U) {
            wprintf(L" native_identity_bindings=%llu",
                (unsigned long long)record->native_identity_count);
        }
        if (record->has_initial_reference_count) {
            wprintf(L" initial_reference_count=%lu",
                (unsigned long)record->initial_reference_count);
        }
        if (record->has_last_reference_count_result) {
            wprintf(L" last_reference_count_result=%lu",
                (unsigned long)record->last_reference_count_result);
        }
        if (record->release_zero_results != 0ULL) {
            wprintf(L" release_zero_observations=%llu",
                (unsigned long long)record->release_zero_results);
        }
        wprintf(L"\n");
    }

    if (count > 100U) {
        wprintf(L"  lifetime_display_limit=100 remaining=%llu\n",
            (unsigned long long)(count - 100U));
    }
}

