#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ws2tcpip.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <stddef.h>
#include <limits.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <wchar.h>
#include <sddl.h>
#include "etl_search_filter.h"
#include "etl_value.h"
#include "com_event.h"
#include "ole_event.h"
#include "event_record.h"
#include "event_catalog.h"
#include "com_identity.h"
#include "etl_decoder.h"
#include "etl_property_format.h"
#include "dde_event.h"

static int is_utf8_string_output_type(USHORT out_type)
{
    return out_type == TDH_OUTTYPE_UTF8 ||
        out_type == TDH_OUTTYPE_XML ||
        out_type == TDH_OUTTYPE_JSON;
}
static int event_property_is_array(const EVENT_PROPERTY_INFO *property)
{
    if (property == NULL) {
        return 0;
    }

    return (property->Flags & (
        PropertyParamCount |
        PropertyParamFixedCount
    )) != 0U || property->count > 1U;
}
static int compare_search_numbers(
    USHORT in_type,
    USHORT out_type,
    const wchar_t *actual,
    const wchar_t *expected,
    int *comparison
)
{
    wchar_t *actual_end = NULL;
    wchar_t *expected_end = NULL;

    if (actual == NULL || expected == NULL || comparison == NULL ||
        actual[0] == L'\0' || expected[0] == L'\0') {
        return 0;
    }

    switch (in_type) {
    case TDH_INTYPE_INT8:
    case TDH_INTYPE_INT16:
    case TDH_INTYPE_INT64: {
        long long actual_value;
        long long expected_value;

        errno = 0;
        actual_value = wcstoll(actual, &actual_end, 10);
        if (errno == ERANGE || actual_end == actual ||
            actual_end == NULL || *actual_end != L'\0') {
            return 0;
        }

        errno = 0;
        expected_value = wcstoll(expected, &expected_end, 10);
        if (errno == ERANGE || expected_end == expected ||
            expected_end == NULL || *expected_end != L'\0') {
            return 0;
        }

        *comparison = actual_value < expected_value ? -1 :
            (actual_value > expected_value ? 1 : 0);
        return 1;
    }
    case TDH_INTYPE_INT32: {
        if (comtrace_etl_is_hex_output_type(out_type)) {
            unsigned long long actual_value;
            unsigned long long expected_value;

            errno = 0;
            actual_value = wcstoull(actual, &actual_end, 16);
            if (errno == ERANGE || actual_end == actual ||
                actual_end == NULL || *actual_end != L'\0') {
                return 0;
            }

            errno = 0;
            expected_value = wcstoull(expected, &expected_end, 16);
            if (errno == ERANGE || expected_end == expected ||
                expected_end == NULL || *expected_end != L'\0') {
                return 0;
            }

            *comparison = actual_value < expected_value ? -1 :
                (actual_value > expected_value ? 1 : 0);
            return 1;
        } else {
            long long actual_value;
            long long expected_value;

            errno = 0;
            actual_value = wcstoll(actual, &actual_end, 10);
            if (errno == ERANGE || actual_end == actual ||
                actual_end == NULL || *actual_end != L'\0') {
                return 0;
            }

            errno = 0;
            expected_value = wcstoll(expected, &expected_end, 10);
            if (errno == ERANGE || expected_end == expected ||
                expected_end == NULL || *expected_end != L'\0') {
                return 0;
            }

            *comparison = actual_value < expected_value ? -1 :
                (actual_value > expected_value ? 1 : 0);
            return 1;
        }
    }
    case TDH_INTYPE_UINT8:
    case TDH_INTYPE_UINT16:
    case TDH_INTYPE_UINT32:
    case TDH_INTYPE_UINT64:
    case TDH_INTYPE_FILETIME:
    case TDH_INTYPE_HEXINT32:
    case TDH_INTYPE_HEXINT64:
    case TDH_INTYPE_POINTER:
    case TDH_INTYPE_SIZET: {
        unsigned long long actual_value;
        unsigned long long expected_value;
        int base = in_type == TDH_INTYPE_HEXINT32 ||
            in_type == TDH_INTYPE_HEXINT64 ||
            in_type == TDH_INTYPE_POINTER ||
            in_type == TDH_INTYPE_SIZET ||
            (in_type != TDH_INTYPE_FILETIME && comtrace_etl_is_hex_output_type(out_type))
                ? 16
                : 10;

        if (expected[0] == L'-' || expected[0] == L'+') {
            return 0;
        }

        errno = 0;
        actual_value = wcstoull(actual, &actual_end, base);
        if (errno == ERANGE || actual_end == actual ||
            actual_end == NULL || *actual_end != L'\0') {
            return 0;
        }

        errno = 0;
        expected_value = wcstoull(expected, &expected_end, base);
        if (errno == ERANGE || expected_end == expected ||
            expected_end == NULL || *expected_end != L'\0') {
            return 0;
        }

        *comparison = actual_value < expected_value ? -1 :
            (actual_value > expected_value ? 1 : 0);
        return 1;
    }
    case TDH_INTYPE_FLOAT:
    case TDH_INTYPE_DOUBLE: {
        double actual_value;
        double expected_value;

        errno = 0;
        actual_value = wcstod(actual, &actual_end);
        if (errno == ERANGE || actual_end == actual ||
            actual_end == NULL || *actual_end != L'\0' ||
            !isfinite(actual_value)) {
            return 0;
        }

        errno = 0;
        expected_value = wcstod(expected, &expected_end);
        if (errno == ERANGE || expected_end == expected ||
            expected_end == NULL || *expected_end != L'\0' ||
            !isfinite(expected_value)) {
            return 0;
        }

        *comparison = actual_value < expected_value ? -1 :
            (actual_value > expected_value ? 1 : 0);
        return 1;
    }
    default:
        return 0;
    }
}

static int search_property_text_matches(
    USHORT in_type,
    USHORT out_type,
    const wchar_t *actual,
    const COMTRACE_ETL_FILTERS *filters
)
{
    int comparison;

    if (actual == NULL || filters == NULL) {
        return 0;
    }

    if (filters->property_match_mode == COMTRACE_PROPERTY_MATCH_CONTAINS) {
        if (in_type != TDH_INTYPE_ANSISTRING &&
            in_type != TDH_INTYPE_UNICODESTRING) {
            return 0;
        }
        return wcsstr(actual, filters->property_value) != NULL;
    }

    if (filters->property_match_mode == COMTRACE_PROPERTY_MATCH_EQUALS) {
        return wcscmp(actual, filters->property_value) == 0;
    }

    if (!compare_search_numbers(
            in_type,
            out_type,
            actual,
            filters->property_value,
            &comparison)) {
        return 0;
    }

    switch (filters->property_match_mode) {
    case COMTRACE_PROPERTY_MATCH_GREATER_THAN:
        return comparison > 0;
    case COMTRACE_PROPERTY_MATCH_GREATER_OR_EQUAL:
        return comparison >= 0;
    case COMTRACE_PROPERTY_MATCH_LESS_THAN:
        return comparison < 0;
    case COMTRACE_PROPERTY_MATCH_LESS_OR_EQUAL:
        return comparison <= 0;
    default:
        return 0;
    }
}

static int format_search_property_value(
    USHORT in_type,
    USHORT out_type,
    const BYTE *value,
    ULONG value_size,
    ULONG pointer_size,
    wchar_t *text,
    size_t text_capacity
)
{
    if (value == NULL || value_size == 0U || text == NULL ||
        text_capacity == 0U) {
        return 0;
    }

    text[0] = L'\0';

    if (out_type == TDH_OUTTYPE_IPV4) {
        if (in_type != TDH_INTYPE_UINT32 || value_size != 4U) {
            return 0;
        }
        _snwprintf_s(
            text,
            text_capacity,
            _TRUNCATE,
            L"%u.%u.%u.%u",
            (unsigned int)value[0],
            (unsigned int)value[1],
            (unsigned int)value[2],
            (unsigned int)value[3]
        );
        return 1;
    }

    if (out_type == TDH_OUTTYPE_IPV6) {
        if (in_type != TDH_INTYPE_BINARY || value_size != 16U ||
            InetNtopW(AF_INET6, value, text, text_capacity) == NULL) {
            return 0;
        }
        return 1;
    }

    if (out_type == TDH_OUTTYPE_SOCKETADDRESS) {
        return in_type == TDH_INTYPE_BINARY &&
            comtrace_etl_format_socket_address(value, value_size, text, text_capacity);
    }

    switch (in_type) {
    case TDH_INTYPE_UNICODESTRING: {
        size_t content_size;
        size_t displayed_size;
        int terminated;
        size_t character_count;

        if (!comtrace_scan_string(
                value,
                value_size,
                sizeof(wchar_t),
                (size_t)value_size,
                &content_size,
                &displayed_size,
                &terminated)) {
            return 0;
        }

        character_count = content_size / sizeof(wchar_t);
        if (character_count >= text_capacity) {
            return 0;
        }

        CopyMemory(text, value, content_size);
        text[character_count] = L'\0';
        return 1;
    }
    case TDH_INTYPE_ANSISTRING: {
        size_t content_size;
        size_t displayed_size;
        int terminated;
        int converted;

        if (!comtrace_scan_string(
                value,
                value_size,
                1U,
                (size_t)value_size,
                &content_size,
                &displayed_size,
                &terminated) ||
            content_size > 1023U) {
            return 0;
        }

        {
            UINT code_page = is_utf8_string_output_type(out_type)
                ? CP_UTF8
                : CP_ACP;
            DWORD conversion_flags = code_page == CP_UTF8
                ? MB_ERR_INVALID_CHARS
                : 0U;

            converted = MultiByteToWideChar(
                code_page,
                conversion_flags,
                (LPCCH)value,
                (int)content_size,
                text,
                (int)text_capacity - 1
            );
        }
        if (converted <= 0 || (size_t)converted >= text_capacity) {
            return 0;
        }
        text[converted] = L'\0';
        return 1;
    }
    case TDH_INTYPE_ANSICHAR:
        if (value_size != 1U) {
            return 0;
        }
        if (MultiByteToWideChar(
                CP_ACP,
                0U,
                (LPCCH)value,
                1,
                text,
                (int)text_capacity - 1
            ) != 1) {
            return 0;
        }
        text[1] = L'\0';
        return 1;
    case TDH_INTYPE_UNICODECHAR:
        if (value_size != sizeof(wchar_t)) {
            return 0;
        }
        CopyMemory(text, value, sizeof(wchar_t));
        text[1] = L'\0';
        return 1;
    case TDH_INTYPE_INT8: {
        int8_t number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        _snwprintf_s(text, text_capacity, _TRUNCATE, L"%d", (int)number);
        return 1;
    }
    case TDH_INTYPE_UINT8: {
        uint8_t number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        if (out_type == TDH_OUTTYPE_HEXINT8) {
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"0x%02X", (unsigned int)number);
        } else {
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"%u", (unsigned int)number);
        }
        return 1;
    }
    case TDH_INTYPE_INT16: {
        int16_t number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        _snwprintf_s(text, text_capacity, _TRUNCATE, L"%d", (int)number);
        return 1;
    }
    case TDH_INTYPE_UINT16: {
        uint16_t number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        if (out_type == TDH_OUTTYPE_HEXINT16) {
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"0x%04X", (unsigned int)number);
        } else if (out_type == TDH_OUTTYPE_PORT) {
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"%u", (unsigned int)ntohs(number));
        } else {
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"%u", (unsigned int)number);
        }
        return 1;
    }
    case TDH_INTYPE_INT32: {
        int32_t number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        if (comtrace_etl_is_hex_output_type(out_type)) {
            uint32_t bits;
            CopyMemory(&bits, value, sizeof(bits));
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"0x%08X", (unsigned int)bits);
        } else {
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"%ld", (long)number);
        }
        return 1;
    }
    case TDH_INTYPE_UINT32: {
        uint32_t number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        if (comtrace_etl_is_hex_output_type(out_type)) {
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"0x%08lX", (unsigned long)number);
        } else {
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"%lu", (unsigned long)number);
        }
        return 1;
    }
    case TDH_INTYPE_INT64: {
        int64_t number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        _snwprintf_s(text, text_capacity, _TRUNCATE, L"%lld", (long long)number);
        return 1;
    }
    case TDH_INTYPE_UINT64:
    case TDH_INTYPE_FILETIME: {
        ULONGLONG number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        if (in_type == TDH_INTYPE_UINT64 &&
            (out_type == TDH_OUTTYPE_HEXINT64 ||
             out_type == TDH_OUTTYPE_CODE_POINTER)) {
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"0x%016llX", (unsigned long long)number);
        } else {
            _snwprintf_s(text, text_capacity, _TRUNCATE, L"%llu", (unsigned long long)number);
        }
        return 1;
    }
    case TDH_INTYPE_FLOAT: {
        float number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        _snwprintf_s(text, text_capacity, _TRUNCATE, L"%.9g", (double)number);
        return 1;
    }
    case TDH_INTYPE_DOUBLE: {
        double number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        _snwprintf_s(text, text_capacity, _TRUNCATE, L"%.17g", number);
        return 1;
    }
    case TDH_INTYPE_BOOLEAN: {
        ULONGLONG number = 0ULL;
        if (value_size != 1U && value_size != 2U &&
            value_size != 4U && value_size != 8U) {
            return 0;
        }
        CopyMemory(&number, value, value_size);
        wcscpy_s(text, text_capacity, number == 0ULL ? L"false" : L"true");
        return 1;
    }
    case TDH_INTYPE_GUID: {
        GUID guid;
        if (value_size != sizeof(guid)) return 0;
        CopyMemory(&guid, value, sizeof(guid));
        _snwprintf_s(
            text,
            text_capacity,
            _TRUNCATE,
            L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
            (unsigned long)guid.Data1,
            (unsigned int)guid.Data2,
            (unsigned int)guid.Data3,
            (unsigned int)guid.Data4[0],
            (unsigned int)guid.Data4[1],
            (unsigned int)guid.Data4[2],
            (unsigned int)guid.Data4[3],
            (unsigned int)guid.Data4[4],
            (unsigned int)guid.Data4[5],
            (unsigned int)guid.Data4[6],
            (unsigned int)guid.Data4[7]
        );
        return 1;
    }
    case TDH_INTYPE_HEXINT32: {
        ULONG number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        _snwprintf_s(text, text_capacity, _TRUNCATE, L"0x%08lX", (unsigned long)number);
        return 1;
    }
    case TDH_INTYPE_HEXINT64: {
        ULONGLONG number;
        if (value_size != sizeof(number)) return 0;
        CopyMemory(&number, value, sizeof(number));
        _snwprintf_s(text, text_capacity, _TRUNCATE, L"0x%016llX", (unsigned long long)number);
        return 1;
    }
    case TDH_INTYPE_POINTER:
    case TDH_INTYPE_SIZET: {
        ULONGLONG number = 0ULL;
        if ((pointer_size != 4U && pointer_size != 8U) ||
            value_size != pointer_size) {
            return 0;
        }
        CopyMemory(&number, value, value_size);
        _snwprintf_s(text, text_capacity, _TRUNCATE, L"0x%llX", (unsigned long long)number);
        return 1;
    }
    case TDH_INTYPE_SYSTEMTIME: {
        ComTraceSystemTime time_value;
        if (!comtrace_decode_systemtime(value, value_size, &time_value)) {
            return 0;
        }
        _snwprintf_s(
            text,
            text_capacity,
            _TRUNCATE,
            L"%04u-%02u-%02uT%02u:%02u:%02u.%03u",
            (unsigned int)time_value.year,
            (unsigned int)time_value.month,
            (unsigned int)time_value.day,
            (unsigned int)time_value.hour,
            (unsigned int)time_value.minute,
            (unsigned int)time_value.second,
            (unsigned int)time_value.milliseconds
        );
        return 1;
    }
    case TDH_INTYPE_SID: {
        PSID sid = (PSID)value;
        LPWSTR sid_text = NULL;
        size_t sid_size;
        size_t sid_text_length;
        int copied;

        if (value_size < 8U) {
            return 0;
        }

        sid_size = 8U + ((size_t)value[1] * sizeof(ULONG));
        if (sid_size > (size_t)value_size ||
            !IsValidSid(sid) ||
            (size_t)GetLengthSid(sid) != sid_size ||
            !ConvertSidToStringSidW(sid, &sid_text)) {
            return 0;
        }

        sid_text_length = wcslen(sid_text);
        if (sid_text_length >= text_capacity) {
            LocalFree(sid_text);
            return 0;
        }

        copied = wcscpy_s(text, text_capacity, sid_text);
        LocalFree(sid_text);
        return copied == 0;
    }
    default:
        return 0;
    }
}

static int hex_character_value(wchar_t character)
{
    if (character >= L'0' && character <= L'9') {
        return (int)(character - L'0');
    }
    if (character >= L'a' && character <= L'f') {
        return (int)(character - L'a') + 10;
    }
    if (character >= L'A' && character <= L'F') {
        return (int)(character - L'A') + 10;
    }
    return -1;
}

static int read_hex_byte(
    const wchar_t *text,
    BYTE *value
)
{
    int high;
    int low;

    if (text == NULL || value == NULL) {
        return 0;
    }

    high = hex_character_value(text[0]);
    low = hex_character_value(text[1]);
    if (high < 0 || low < 0) {
        return 0;
    }

    *value = (BYTE)((high << 4) | low);
    return 1;
}

static int get_hex_pattern_size(
    const wchar_t *expected,
    size_t *pattern_size
)
{
    size_t expected_length;

    if (expected == NULL || pattern_size == NULL ||
        _wcsnicmp(expected, L"hex:", 4U) != 0) {
        return 0;
    }

    expected_length = wcslen(expected);
    if (expected_length < 4U ||
        ((expected_length - 4U) % 2U) != 0U) {
        return 0;
    }

    *pattern_size = (expected_length - 4U) / 2U;
    return 1;
}

static int search_binary_property_matches(
    const BYTE *value,
    ULONG value_size,
    const wchar_t *expected
)
{
    size_t pattern_size;
    size_t index;

    if (value == NULL ||
        !get_hex_pattern_size(expected, &pattern_size) ||
        pattern_size != (size_t)value_size) {
        return 0;
    }

    for (index = 0U; index < pattern_size; ++index) {
        BYTE expected_byte;

        if (!read_hex_byte(expected + 4U + index * 2U, &expected_byte) ||
            value[index] != expected_byte) {
            return 0;
        }
    }

    return 1;
}

static int search_binary_property_contains(
    const BYTE *value,
    ULONG value_size,
    const wchar_t *expected
)
{
    size_t pattern_size;
    size_t offset;

    if (value == NULL ||
        !get_hex_pattern_size(expected, &pattern_size) ||
        pattern_size == 0U ||
        pattern_size > (size_t)value_size) {
        return 0;
    }

    for (offset = 0U; offset <= (size_t)value_size - pattern_size; ++offset) {
        size_t index;
        int matches = 1;

        for (index = 0U; index < pattern_size; ++index) {
            BYTE expected_byte;

            if (!read_hex_byte(
                    expected + 4U + index * 2U,
                    &expected_byte) ||
                value[offset + index] != expected_byte) {
                matches = 0;
                break;
            }
        }

        if (matches) {
            return 1;
        }
    }

    return 0;
}

static int get_event_property_name(
    const BYTE *metadata_buffer,
    ULONG metadata_size,
    const EVENT_PROPERTY_INFO *property,
    const wchar_t **name
)
{
    ULONG name_offset;
    ULONG remaining;
    ULONG name_length = 0U;

    if (metadata_buffer == NULL || property == NULL || name == NULL) {
        return 0;
    }

    name_offset = property->NameOffset;
    if (name_offset >= metadata_size ||
        (name_offset % (ULONG)sizeof(wchar_t)) != 0U) {
        return 0;
    }

    *name = (const wchar_t *)(metadata_buffer + name_offset);
    remaining = (metadata_size - name_offset) / (ULONG)sizeof(wchar_t);
    while (name_length < remaining && (*name)[name_length] != L'\0') {
        ++name_length;
    }

    return name_length < remaining;
}

static int event_property_value_matches(
    const EVENT_RECORD *event_record,
    const EVENT_PROPERTY_INFO *property,
    const wchar_t *name,
    const wchar_t *const *parent_names,
    const ULONG *parent_indices,
    ULONG parent_count,
    const COMTRACE_ETL_FILTERS *filters,
    ULONG pointer_size
)
{
    COMTRACE_ETL_PROPERTY_VALUE property_value;
    COMTRACE_ETL_PROPERTY_READ_STATUS read_status;
    USHORT in_type;
    USHORT out_type;
    BYTE *value;
    ULONG value_size;
    wchar_t actual[1024];
    int matched = 0;

    if (property == NULL ||
        name == NULL ||
        filters == NULL ||
        (property->Flags & PropertyStruct) != 0U) {
        return 0;
    }

    if (event_property_is_array(property)) {
        if (!filters->has_property_index) {
            return 0;
        }
    } else if (filters->has_property_index) {
        return 0;
    }

    if ((property->Flags & PropertyHasCustomSchema) != 0U) {
        in_type = property->customSchemaType.InType;
        out_type = property->customSchemaType.OutType;
    } else {
        in_type = property->nonStructType.InType;
        out_type = property->nonStructType.OutType;
    }
    ZeroMemory(&property_value, sizeof(property_value));
    read_status = comtrace_etl_read_property_value(
        event_record,
        property,
        name,
        parent_names,
        parent_indices,
        parent_count,
        filters->has_property_index
            ? filters->property_index
            : 0xFFFFFFFFUL,
        &property_value
    );
    if (read_status != COMTRACE_ETL_PROPERTY_READ_SUCCESS) {
        comtrace_etl_property_value_destroy(&property_value);
        return 0;
    }

    value = property_value.data;
    value_size = property_value.size;
    if ((property->Flags & PropertyHasCustomSchema) != 0U) {
        if (filters->property_match_mode == COMTRACE_PROPERTY_MATCH_EQUALS) {
            matched = search_binary_property_matches(
                value,
                value_size,
                filters->property_value
            );
        } else if (filters->property_match_mode == COMTRACE_PROPERTY_MATCH_CONTAINS) {
            matched = search_binary_property_contains(
                value,
                value_size,
                filters->property_value
            );
        }
        comtrace_etl_property_value_destroy(&property_value);
        return matched;
    }

    if (comtrace_etl_normalize_property_payload(
            &in_type,
            &value,
            &value_size,
            pointer_size)) {
        if (in_type == TDH_INTYPE_BINARY &&
            out_type != TDH_OUTTYPE_IPV6 &&
            out_type != TDH_OUTTYPE_SOCKETADDRESS &&
            filters->property_match_mode == COMTRACE_PROPERTY_MATCH_EQUALS) {
            matched = search_binary_property_matches(
                value,
                value_size,
                filters->property_value
            );
        } else if (in_type == TDH_INTYPE_BINARY &&
                   out_type != TDH_OUTTYPE_IPV6 &&
                   out_type != TDH_OUTTYPE_SOCKETADDRESS &&
                   filters->property_match_mode == COMTRACE_PROPERTY_MATCH_CONTAINS) {
            matched = search_binary_property_contains(
                value,
                value_size,
                filters->property_value
            );
        } else if (format_search_property_value(
                in_type,
                out_type,
                value,
                value_size,
                pointer_size,
                actual,
                _countof(actual)
            )) {
            matched = search_property_text_matches(in_type, out_type, actual, filters);
        }
    }

    comtrace_etl_property_value_destroy(&property_value);
    return matched;
}

static int event_struct_property_matches(
    const EVENT_RECORD *event_record,
    const BYTE *metadata_buffer,
    ULONG metadata_size,
    const EVENT_PROPERTY_INFO *properties,
    ULONG property_count,
    const EVENT_PROPERTY_INFO *property,
    const wchar_t *name,
    const wchar_t *path,
    const wchar_t *const *parent_names,
    const ULONG *parent_indices,
    ULONG parent_count,
    const COMTRACE_ETL_FILTERS *filters,
    ULONG pointer_size
)
{
    ULONG member_start;
    ULONG member_count;
    ULONG member_index;
    size_t component_length;
    const wchar_t *separator;
    const wchar_t *nested_names[COMTRACE_ETL_MAX_PROPERTY_DEPTH];
    ULONG nested_indices[COMTRACE_ETL_MAX_PROPERTY_DEPTH];
    ULONG index;

    if (property == NULL || name == NULL || path == NULL ||
        path[0] == L'\0' ||
        (property->Flags & PropertyStruct) == 0U ||
        parent_count >= COMTRACE_ETL_MAX_PROPERTY_DEPTH) {
        return 0;
    }

    if (event_property_is_array(property)) {
        if (!filters->property_index_on_struct ||
            parent_count != filters->property_index_component) {
            return 0;
        }
    } else if (filters->property_index_on_struct &&
               parent_count == filters->property_index_component) {
        return 0;
    }

    member_start = property->structType.StructStartIndex;
    member_count = property->structType.NumOfStructMembers;
    if (member_start > property_count ||
        member_count > property_count - member_start) {
        return 0;
    }

    for (index = 0U; index < parent_count; ++index) {
        nested_names[index] = parent_names[index];
        nested_indices[index] = parent_indices[index];
    }
    nested_names[parent_count] = name;
    nested_indices[parent_count] =
        filters->property_index_on_struct &&
        parent_count == filters->property_index_component
            ? filters->property_index
            : 0xFFFFFFFFUL;

    separator = wcschr(path, L'.');
    component_length = separator == NULL
        ? wcslen(path)
        : (size_t)(separator - path);

    for (member_index = member_start;
         member_index < member_start + member_count;
         ++member_index) {
        const EVENT_PROPERTY_INFO *member = &properties[member_index];
        const wchar_t *member_name;
        size_t member_name_length;

        if (!get_event_property_name(
                metadata_buffer,
                metadata_size,
                member,
                &member_name)) {
            continue;
        }

        member_name_length = wcslen(member_name);
        if (member_name_length != component_length ||
            wmemcmp(member_name, path, component_length) != 0) {
            continue;
        }

        if (separator != NULL) {
            return event_struct_property_matches(
                event_record,
                metadata_buffer,
                metadata_size,
                properties,
                property_count,
                member,
                member_name,
                separator + 1,
                nested_names,
                nested_indices,
                parent_count + 1U,
                filters,
                pointer_size
            );
        }

        {
            COMTRACE_ETL_FILTERS leaf_filters = *filters;

            if (leaf_filters.property_index_on_struct) {
                leaf_filters.has_property_index = FALSE;
                leaf_filters.property_index_on_struct = FALSE;
            }

            return event_property_value_matches(
                event_record,
                member,
                member_name,
                nested_names,
                nested_indices,
                parent_count + 1U,
                &leaf_filters,
                pointer_size
            );
        }
    }

    return 0;
}

static int event_property_matches_filter(
    const EVENT_RECORD *event_record,
    const COMTRACE_ETL_FILTERS *filters,
    ULONG pointer_size
)
{
    COMTRACE_ETL_EVENT_INFO decoded_info;
    COMTRACE_ETL_EVENT_INFO_STATUS info_status;
    TRACE_EVENT_INFO *event_info;
    const BYTE *buffer;
    ULONG buffer_size;
    ULONG index;
    const wchar_t *const no_parent_names[1] = { NULL };
    const ULONG no_parent_indices[1] = { 0xFFFFFFFFUL };
    const wchar_t *separator;
    size_t root_name_length;
    int matched = 0;

    ZeroMemory(&decoded_info, sizeof(decoded_info));
    info_status = comtrace_etl_event_info_open(event_record, &decoded_info);
    if (info_status != COMTRACE_ETL_EVENT_INFO_SUCCESS) {
        return 0;
    }

    event_info = decoded_info.info;
    buffer = decoded_info.buffer;
    buffer_size = decoded_info.size;
    separator = wcschr(filters->property_name, L'.');
    root_name_length = separator == NULL
        ? wcslen(filters->property_name)
        : (size_t)(separator - filters->property_name);

    for (index = 0U; index < event_info->TopLevelPropertyCount; ++index) {
        const EVENT_PROPERTY_INFO *property =
            &event_info->EventPropertyInfoArray[index];
        const wchar_t *name;

        if (!get_event_property_name(
                buffer,
                buffer_size,
                property,
                &name)) {
            continue;
        }

        if (wcslen(name) != root_name_length ||
            wmemcmp(name, filters->property_name, root_name_length) != 0) {
            continue;
        }

        if (separator == NULL) {
            if (!filters->property_index_on_struct) {
                matched = event_property_value_matches(
                    event_record,
                    property,
                    name,
                    no_parent_names,
                    no_parent_indices,
                    0U,
                    filters,
                    pointer_size
                );
            }
        } else if (separator[1] != L'\0') {
            matched = event_struct_property_matches(
                event_record,
                buffer,
                buffer_size,
                event_info->EventPropertyInfoArray,
                event_info->PropertyCount,
                property,
                name,
                separator + 1,
                no_parent_names,
                no_parent_indices,
                0U,
                filters,
                pointer_size
            );
        }

        break;
    }

    comtrace_etl_event_info_close(&decoded_info);
    return matched;
}

int comtrace_etl_event_matches_filters(
    const EVENT_RECORD *event_record,
    const COMTRACE_ETL_FILTERS *filters,
    ULONG pointer_size
)
{
    const wchar_t *operation = NULL;
    const wchar_t *phase = NULL;

    if (event_record == NULL) {
        return 0;
    }

    if (filters == NULL) {
        return 1;
    }

    if (filters->has_provider_id &&
        memcmp(
            &event_record->EventHeader.ProviderId,
            &filters->provider_id,
            sizeof(GUID)
        ) != 0) {
        return 0;
    }

    if (filters->has_event_id &&
        event_record->EventHeader.EventDescriptor.Id != filters->event_id) {
        return 0;
    }

    if (filters->has_process_id &&
        event_record->EventHeader.ProcessId != filters->process_id) {
        return 0;
    }

    if (filters->has_thread_id &&
        event_record->EventHeader.ThreadId != filters->thread_id) {
        return 0;
    }

    if (filters->com_only &&
        !comtrace_classify_com_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &operation,
            &phase
        ) &&
        !comtrace_etl_is_com_lifetime_event_record(event_record)) {
        return 0;
    }

    operation = NULL;
    phase = NULL;
    if (filters->ole_only &&
        !comtrace_classify_ole_event(
            &event_record->EventHeader.ProviderId,
            event_record->EventHeader.EventDescriptor.Id,
            event_record->EventHeader.EventDescriptor.Version,
            event_record->EventHeader.EventDescriptor.Opcode,
            &operation,
            &phase
        )) {
        return 0;
    }

    operation = NULL;
    phase = NULL;
    if (filters->has_class_id ||
        filters->has_interface_id ||
        filters->has_object_id) {
        COMTRACE_COM_OBJECT_IDENTITY identity;

        if (comtrace_extract_com_object_identity(event_record, &identity) !=
            COMTRACE_IDENTITY_SUCCESS) {
            return 0;
        }
        if (filters->has_class_id &&
            (!identity.has_clsid ||
             memcmp(&identity.clsid, &filters->class_id, sizeof(GUID)) != 0)) {
            return 0;
        }
        if (filters->has_interface_id &&
            (!identity.has_iid ||
             memcmp(&identity.iid, &filters->interface_id, sizeof(GUID)) != 0)) {
            return 0;
        }
        if (filters->has_object_id &&
            (!identity.has_oid || identity.oid != filters->object_id)) {
            return 0;
        }
    }

    if (filters->has_lifetime_object_id) {
        ULONGLONG object_instance_id = 0ULL;
        if (comtrace_extract_uint64_property(
                event_record, L"ObjectInstanceId", &object_instance_id
            ) != COMTRACE_IDENTITY_SUCCESS ||
            object_instance_id != filters->lifetime_object_id) {
            return 0;
        }
    }

    if (filters->has_activity_id) {
        COMTRACE_ACTIVITY_IDS activity_ids;
        if (comtrace_extract_activity_ids(event_record, &activity_ids) !=
            COMTRACE_IDENTITY_SUCCESS ||
            ((!activity_ids.has_activity_id ||
              memcmp(&activity_ids.activity_id, &filters->activity_id, sizeof(GUID)) != 0) &&
             (!activity_ids.has_related_activity_id ||
              memcmp(&activity_ids.related_activity_id, &filters->activity_id, sizeof(GUID)) != 0))) {
            return 0;
        }
    }

    if (filters->has_property_name &&
        !event_property_matches_filter(
            event_record,
            filters,
            pointer_size
        )) {
        return 0;
    }

    return 1;
}

