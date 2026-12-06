#include "etl_property_format.h"

#include <limits.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <wchar.h>

static int expect_name(const wchar_t *actual, const wchar_t *expected)
{
    if (wcscmp(actual, expected) != 0) {
        fwprintf(stderr, L"Expected %ls, got %ls\n", expected, actual);
        return 0;
    }
    return 1;
}

static int expect_normalized_payload(
    USHORT input_type,
    BYTE *buffer,
    ULONG buffer_size,
    ULONG pointer_size,
    USHORT expected_type,
    ULONG expected_offset,
    const BYTE *expected_data,
    ULONG expected_size
)
{
    BYTE *payload = buffer;
    ULONG payload_size = buffer_size;

    if (!comtrace_etl_normalize_property_payload(
            &input_type,
            &payload,
            &payload_size,
            pointer_size) ||
        input_type != expected_type ||
        payload != buffer + expected_offset ||
        payload_size != expected_size ||
        (expected_size != 0U &&
         memcmp(payload, expected_data, expected_size) != 0)) {
        fwprintf(stderr, L"ETW payload normalization failed for type %u\n", (unsigned int)input_type);
        return 0;
    }

    return 1;
}

static int test_payload_normalization(void)
{
    BYTE counted_unicode[] = { 4U, 0U, 'T', 0U, 'e', 0U };
    BYTE reversed_unicode[] = { 0U, 4U, 'O', 0U, 'K', 0U };
    BYTE counted_ansi[] = { 3U, 0U, 'O', 'K', '!' };
    BYTE reversed_ansi[] = { 0U, 4U, 'T', 'e', 's', 't' };
    BYTE counted_binary[] = { 2U, 0U, 0xAAU, 0xBBU };
    BYTE hex_dump[] = { 4U, 0U, 0U, 0U, 0x11U, 0x22U, 0x33U, 0x44U };
    BYTE nonterminated[] = { 'O', 0U, 'K', 0U };
    BYTE wbem_sid[28] = {
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
        1U, 1U, 0U, 0U, 0U, 0U, 0U, 5U,
        21U, 0U, 0U, 0U
    };
    static const BYTE expected_unicode[] = { 'T', 0U, 'e', 0U };
    static const BYTE expected_reversed_unicode[] = { 'O', 0U, 'K', 0U };
    static const BYTE expected_counted_ansi[] = { 'O', 'K', '!' };
    static const BYTE expected_ansi[] = { 'T', 'e', 's', 't' };
    static const BYTE expected_binary[] = { 0xAAU, 0xBBU };
    static const BYTE expected_hex[] = { 0x11U, 0x22U, 0x33U, 0x44U };
    static const BYTE expected_sid[] = {
        1U, 1U, 0U, 0U, 0U, 0U, 0U, 5U, 21U, 0U, 0U, 0U
    };

    return
        expect_normalized_payload(
            TDH_INTYPE_MANIFEST_COUNTEDSTRING,
            counted_unicode,
            (ULONG)sizeof(counted_unicode),
            8U,
            TDH_INTYPE_UNICODESTRING,
            2U,
            expected_unicode,
            (ULONG)sizeof(expected_unicode)
        ) &&
        expect_normalized_payload(
            TDH_INTYPE_REVERSEDCOUNTEDSTRING,
            reversed_unicode,
            (ULONG)sizeof(reversed_unicode),
            8U,
            TDH_INTYPE_UNICODESTRING,
            2U,
            expected_reversed_unicode,
            (ULONG)sizeof(expected_reversed_unicode)
        ) &&
        expect_normalized_payload(
            TDH_INTYPE_COUNTEDANSISTRING,
            counted_ansi,
            (ULONG)sizeof(counted_ansi),
            8U,
            TDH_INTYPE_ANSISTRING,
            2U,
            expected_counted_ansi,
            (ULONG)sizeof(expected_counted_ansi)
        ) &&
        expect_normalized_payload(
            TDH_INTYPE_REVERSEDCOUNTEDANSISTRING,
            reversed_ansi,
            (ULONG)sizeof(reversed_ansi),
            8U,
            TDH_INTYPE_ANSISTRING,
            2U,
            expected_ansi,
            (ULONG)sizeof(expected_ansi)
        ) &&
        expect_normalized_payload(
            TDH_INTYPE_MANIFEST_COUNTEDBINARY,
            counted_binary,
            (ULONG)sizeof(counted_binary),
            8U,
            TDH_INTYPE_BINARY,
            2U,
            expected_binary,
            (ULONG)sizeof(expected_binary)
        ) &&
        expect_normalized_payload(
            TDH_INTYPE_HEXDUMP,
            hex_dump,
            (ULONG)sizeof(hex_dump),
            8U,
            TDH_INTYPE_HEXDUMP,
            4U,
            expected_hex,
            (ULONG)sizeof(expected_hex)
        ) &&
        expect_normalized_payload(
            TDH_INTYPE_NONNULLTERMINATEDSTRING,
            nonterminated,
            (ULONG)sizeof(nonterminated),
            8U,
            TDH_INTYPE_UNICODESTRING,
            0U,
            nonterminated,
            (ULONG)sizeof(nonterminated)
        ) &&
        expect_normalized_payload(
            TDH_INTYPE_WBEMSID,
            wbem_sid,
            (ULONG)sizeof(wbem_sid),
            8U,
            TDH_INTYPE_SID,
            16U,
            expected_sid,
            (ULONG)sizeof(expected_sid)
        );
}


static int test_mapped_numeric_value(void)
{
    static const BYTE uint32_value[] = { 0x78U, 0x56U, 0x34U, 0x12U };
    static const BYTE pointer64_value[] = {
        0x78U, 0x56U, 0x34U, 0x12U, 0U, 0U, 0U, 0U
    };
    static const BYTE pointer64_out_of_map_range[] = {
        0U, 0U, 0U, 0U, 1U, 0U, 0U, 0U
    };
    static const BYTE boolean8[] = { 1U };
    static const BYTE boolean16[] = { 1U, 0U };
    static const BYTE boolean32[] = { 1U, 0U, 0U, 0U };
    static const BYTE boolean64[] = { 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };
    static const BYTE boolean64_out_of_map_range[] = {
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U
    };
    ULONG number = 0U;

    if (!comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_UINT32, uint32_value,
            (ULONG)sizeof(uint32_value), 8U, &number) ||
        number != 0x12345678U) {
        fwprintf(stderr, L"UINT32 value-map conversion failed.\n");
        return 0;
    }

    if (!comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_BOOLEAN, boolean8,
            (ULONG)sizeof(boolean8), 8U, &number) ||
        number != 1U ||
        !comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_BOOLEAN, boolean16,
            (ULONG)sizeof(boolean16), 8U, &number) ||
        number != 1U ||
        !comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_BOOLEAN, boolean32,
            (ULONG)sizeof(boolean32), 8U, &number) ||
        number != 1U ||
        !comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_BOOLEAN, boolean64,
            (ULONG)sizeof(boolean64), 8U, &number) ||
        number != 1U ||
        !comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_BOOLEAN, boolean8,
            (ULONG)sizeof(boolean8), 4U, &number) ||
        number != 1U) {
        fwprintf(stderr, L"Boolean value-map conversion rejected a supported width.\n");
        return 0;
    }

    if (comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_BOOLEAN, boolean64_out_of_map_range,
            (ULONG)sizeof(boolean64_out_of_map_range), 8U, &number) ||
        comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_BOOLEAN, boolean32,
            3U, 8U, &number)) {
        fwprintf(stderr, L"Invalid Boolean value-map width or range was accepted.\n");
        return 0;
    }

    if (!comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_POINTER, uint32_value,
            (ULONG)sizeof(uint32_value), 4U, &number) ||
        number != 0x12345678U) {
        fwprintf(stderr, L"32-bit pointer value-map conversion failed.\n");
        return 0;
    }

    if (!comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_POINTER, pointer64_value,
            (ULONG)sizeof(pointer64_value), 8U, &number) ||
        number != 0x12345678U) {
        fwprintf(stderr, L"64-bit pointer value-map conversion failed.\n");
        return 0;
    }

    if (comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_POINTER, pointer64_value,
            (ULONG)sizeof(pointer64_value), 4U, &number) ||
        comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_POINTER, uint32_value,
            (ULONG)sizeof(uint32_value), 8U, &number) ||
        comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_SIZET, pointer64_value,
            (ULONG)sizeof(pointer64_value), 4U, &number) ||
        comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_SIZET, uint32_value,
            (ULONG)sizeof(uint32_value), 8U, &number) ||
        comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_POINTER, uint32_value,
            (ULONG)sizeof(uint32_value), 0U, &number)) {
        fwprintf(stderr, L"Pointer-size mismatch was accepted by value-map conversion.\n");
        return 0;
    }

    if (!comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_SIZET, uint32_value,
            (ULONG)sizeof(uint32_value), 4U, &number) ||
        number != 0x12345678U ||
        !comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_SIZET, pointer64_value,
            (ULONG)sizeof(pointer64_value), 8U, &number) ||
        number != 0x12345678U) {
        fwprintf(stderr, L"SIZET value-map conversion failed.\n");
        return 0;
    }

    if (comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_POINTER, pointer64_out_of_map_range,
            (ULONG)sizeof(pointer64_out_of_map_range), 8U, &number)) {
        fwprintf(stderr, L"Out-of-range pointer value was accepted by value-map conversion.\n");
        return 0;
    }

    if (comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_UINT32, NULL, 4U, 4U, &number) ||
        comtrace_etl_get_mapped_numeric_value(
            TDH_INTYPE_UINT32, uint32_value, 4U, 4U, NULL)) {
        fwprintf(stderr, L"Null value-map conversion arguments were accepted.\n");
        return 0;
    }

    return 1;
}

static int test_fixed_property_length_validation(void)
{
    BYTE metadata[offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray)] = { 0U };
    EVENT_PROPERTY_INFO property;
    BYTE value[4] = { 1U, 2U, 3U, 4U };

    memset(&property, 0, sizeof(property));
    property.Flags = PropertyParamFixedLength;
    property.length = (USHORT)sizeof(ULONGLONG);

    return !comtrace_etl_print_tdh_formatted_property(
        metadata,
        (ULONG)sizeof(metadata),
        &property,
        TDH_INTYPE_UINT32,
        TDH_OUTTYPE_NULL,
        value,
        (ULONG)sizeof(value),
        4U
    );
}

int main(void)
{
    if (!test_payload_normalization() ||
        !test_mapped_numeric_value() ||
        !test_fixed_property_length_validation()) {
        return 1;
    }

    if (!expect_name(comtrace_etl_input_type_name(TDH_INTYPE_UINT32), L"UINT32") ||
        !expect_name(comtrace_etl_input_type_name(TDH_INTYPE_WBEMSID), L"WBEMSID") ||
        !expect_name(comtrace_etl_input_type_name(TDH_INTYPE_HEXDUMP), L"HEXDUMP") ||
        !expect_name(comtrace_etl_input_type_name(USHRT_MAX), L"UNKNOWN") ||
        !expect_name(comtrace_etl_output_type_name(TDH_OUTTYPE_DATETIME), L"DATETIME") ||
        !expect_name(comtrace_etl_output_type_name(TDH_OUTTYPE_JSON), L"JSON") ||
        !expect_name(comtrace_etl_output_type_name(TDH_OUTTYPE_PKCS7_WITH_TYPE_INFO), L"PKCS7_WITH_TYPE_INFO") ||
        !expect_name(comtrace_etl_output_type_name(TDH_OUTTYPE_NOPRINT), L"NOPRINT") ||
        !expect_name(comtrace_etl_output_type_name(USHRT_MAX), L"UNKNOWN")) {
        return 1;
    }

    wprintf(L"ETW property format tests passed.\n");
    return 0;
}
