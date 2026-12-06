#ifndef COMTRACE_ETL_SEARCH_FILTER_H
#define COMTRACE_ETL_SEARCH_FILTER_H

#include <windows.h>
#include <evntcons.h>
#include <stddef.h>
#include "etl_inspect.h"

int comtrace_etl_event_matches_filters(
    const EVENT_RECORD *event_record,
    const COMTRACE_ETL_FILTERS *filters,
    ULONG pointer_size
);

int comtrace_etl_is_hex_output_type(USHORT out_type);

int comtrace_etl_format_socket_address(
    const BYTE *value,
    ULONG value_size,
    wchar_t *text,
    size_t text_capacity
);

BOOL comtrace_etl_is_com_lifetime_event_record(
    const EVENT_RECORD *event_record
);

#endif
