#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <limits.h>
#include "etl_inspect_internal.h"
#include "com_event.h"
#include "ole_event.h"
#include "com_identity.h"
#include "process_lifecycle.h"
#include "image_lifecycle.h"
#include "relationship_graph.h"

void comtrace_etl_add_process_lifecycle_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
)
{
    if (context == NULL ||
        event_record == NULL ||
        !comtrace_process_lifecycle_is_event(event_record)) {
        return;
    }

    {
        COMTRACE_PROCESS_EVENT process_event;
        COMTRACE_PROCESS_LIFECYCLE_STATUS process_status;

        process_status = comtrace_process_lifecycle_extract(
            event_record,
            &process_event
        );

        if (process_status == COMTRACE_PROCESS_LIFECYCLE_SUCCESS) {
            process_status = comtrace_process_lifecycle_catalog_add(
                &context->process_lifecycle,
                &process_event
            );

            if (process_status != COMTRACE_PROCESS_LIFECYCLE_SUCCESS) {
                context->graph_status = COMTRACE_GRAPH_ALLOCATION_FAILED;
            }
        } else if (context->process_lifecycle_failures != ULLONG_MAX) {
            ++context->process_lifecycle_failures;
        }
    }
}

void comtrace_etl_add_image_lifecycle_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record)
{
    COMTRACE_IMAGE_EVENT image_event;
    COMTRACE_IMAGE_LIFECYCLE_STATUS status;

    if (context == NULL || event_record == NULL ||
        !comtrace_image_lifecycle_is_event(event_record)) {
        return;
    }

    status = comtrace_image_lifecycle_extract(
        event_record, context->pointer_size, &image_event);
    if (status == COMTRACE_IMAGE_LIFECYCLE_SUCCESS) {
        image_event.record_index = context->total_events;
        status = comtrace_image_lifecycle_catalog_add(
            &context->image_lifecycle, &image_event);
        comtrace_image_event_destroy(&image_event);
    }
    if (status != COMTRACE_IMAGE_LIFECYCLE_SUCCESS) {
        context->image_lifecycle_status = status;
        if (context->image_lifecycle_failures != ULLONG_MAX)
            ++context->image_lifecycle_failures;
    }
}

void comtrace_etl_add_relationship_graph_event(
    ETL_INSPECT_CONTEXT *context,
    const EVENT_RECORD *event_record
)
{
    const wchar_t *operation = NULL;
    const wchar_t *phase = NULL;
    COMTRACE_COM_OBJECT_IDENTITY identity;
    COMTRACE_ACTIVITY_IDS activity_ids;
    COMTRACE_ACTIVITY_IDS *activity_ids_ptr = NULL;
    int is_com_event;
    int is_ole_event;

    if (context == NULL || event_record == NULL) {
        return;
    }


    is_com_event = comtrace_classify_com_event(
        &event_record->EventHeader.ProviderId,
        event_record->EventHeader.EventDescriptor.Id,
        event_record->EventHeader.EventDescriptor.Version,
        event_record->EventHeader.EventDescriptor.Opcode,
        &operation,
        &phase
    );
    is_ole_event = comtrace_classify_ole_event(
        &event_record->EventHeader.ProviderId,
        event_record->EventHeader.EventDescriptor.Id,
        event_record->EventHeader.EventDescriptor.Version,
        event_record->EventHeader.EventDescriptor.Opcode,
        &operation,
        &phase
    );

    if (!is_com_event && !is_ole_event) {
        return;
    }

    ZeroMemory(&identity, sizeof(identity));

    if (is_com_event) {
        if (comtrace_extract_com_object_identity(event_record, &identity) !=
            COMTRACE_IDENTITY_SUCCESS) {
            return;
        }
    } else {
        identity.process_id = event_record->EventHeader.ProcessId;
        identity.thread_id = event_record->EventHeader.ThreadId;
        identity.timestamp = event_record->EventHeader.TimeStamp.QuadPart;
        identity.has_process_id = identity.process_id != 0U;
        identity.has_thread_id = identity.thread_id != 0U;
        identity.has_timestamp = TRUE;
    }

    if (comtrace_extract_activity_ids(event_record, &activity_ids) ==
        COMTRACE_IDENTITY_SUCCESS) {
        activity_ids_ptr = &activity_ids;
    }

    if (comtrace_relationship_graph_add_event_with_lifecycle(
            &context->relationship_graph,
            &identity,
            activity_ids_ptr,
            &context->process_lifecycle
        ) != COMTRACE_GRAPH_SUCCESS) {
        context->graph_status = COMTRACE_GRAPH_ALLOCATION_FAILED;
    }
}


