#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tdh.h>
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <wchar.h>
#include "etw_capture.h"
#include "etl_inspect.h"
#include "trace_compare.h"
#include "com_registry_catalog.h"
#include "pe_inspect.h"
#include "analysis_adapters.h"
#include "comtrace_analysis.h"
#include "comtrace_version.h"

#define ARRAY_COUNT(values) (sizeof(values) / sizeof((values)[0]))

typedef struct {
    const wchar_t *system_name;
    const wchar_t *display_name;
    const wchar_t *guid;
} COMTRACE_PROVIDER;

static const COMTRACE_PROVIDER known_providers[] = {
    {
        L"Microsoft-Windows-COMRuntime",
        L"Microsoft-Windows-COMRuntime",
        L"{BF406804-6AFA-46E7-8A48-6C357E1D6D61}"
    },
    {
        L"Microsoft-Windows-COM-Perf",
        L"Microsoft-Windows-COM-Perf",
        L"{B8D6861B-D20F-4EEC-BBAE-87E0DD80602B}"
    },
    {
        L"Microsoft-Windows-COM-RundownInstrumentation",
        L"Microsoft-Windows-COM-RundownInstrumentation",
        L"{2957313D-FCAA-5D4A-2F69-32CE5F0AC44E}"
    },
    {
        L"Microsoft-Windows-RPC",
        L"Microsoft-Windows-RPC",
        L"{6AD52B32-D609-4BE9-AE07-CE8DAE937E39}"
    },
    {
        L"Microsoft-Windows-RPCSS",
        L"Microsoft-Windows-RPCSS",
        L"{D8975F88-7DDB-4ED0-91BF-3ADF48C48E0C}"
    },
    {
        L"ComTrace.COMLifetime",
        L"ComTrace COM Lifetime Instrumentation",
        L"{6F3B5E21-7C14-4A90-9D42-81316CE2A750}"
    },
    {
        L"ComTrace.DDE",
        L"ComTrace DDE Instrumentation",
        L"{7B6D4A21-9E35-4C80-A172-5394B6D80F21}"
    }
};

static void print_usage(const wchar_t *program_name)
{
    wprintf(L"ComTrace - investigate COM, OLE, and RPC activity on Windows\n\n");
    wprintf(L"What would you like to do?\n\n");
    wprintf(L"Examples below use PowerShell.\n\n");

    wprintf(L"Capture activity\n");
    wprintf(L"  Record COM/OLE activity to an ETL trace. Use an elevated PowerShell window.\n");
    wprintf(L"  Duration: 1 to 3600 seconds.\n");
    wprintf(L"  & \"%ls\" --capture 60 capture.etl\n\n", program_name);

    wprintf(L"Understand a trace\n");
    wprintf(L"  Summarize events, processes, calls, and activity timelines.\n");
    wprintf(L"  & \"%ls\" --inspect capture.etl\n", program_name);
    wprintf(L"  & \"%ls\" --inspect capture.etl 200  (show up to 200 events)\n", program_name);
    wprintf(L"  & \"%ls\" --inspect capture.etl --analysis-json  (export the analysis document)\n", program_name);
    wprintf(L"  & \"%ls\" --inspect capture.etl --analysis-json --pe-image application.exe --pid 1234 --generation 1\n", program_name);
    wprintf(L"  Uses the selected PID/generation and emits candidates only when the executable path is observed.\n\n");

    wprintf(L"Find something in a trace\n");
    wprintf(L"  Search all events, or narrow results by type, process, provider, or identifier.\n");
    wprintf(L"  & \"%ls\" --search capture.etl --com --pid 1234\n", program_name);
    wprintf(L"  & \"%ls\" --search capture.etl --clsid GUID\n", program_name);
    wprintf(L"  & \"%ls\" --search capture.etl --property Operation --contains Activate\n\n", program_name);

    wprintf(L"Compare two traces\n");
    wprintf(L"  Show changes between two ETL or CTRA traces. Add --json for structured output.\n");
    wprintf(L"  & \"%ls\" --compare before.etl after.etl\n", program_name);
    wprintf(L"  & \"%ls\" --compare before.ctra after.ctra --json\n", program_name);
    wprintf(L"  & \"%ls\" --compare before.etl after.etl --analysis-json\n\n", program_name);

    wprintf(L"Inspect a PE image\n");
    wprintf(L"  Read headers, sections, imports/exports, resources, manifests, TLS, load configuration, and PDB metadata.\n");
    wprintf(L"  Add --json for the central analysis document format.\n");
    wprintf(L"  & \"%ls\" --inspect-pe application.dll\n", program_name);
    wprintf(L"  & \"%ls\" --inspect-pe application.dll --json\n\n", program_name);

    wprintf(L"Inspect COM registrations\n");
    wprintf(L"  List registered COM classes and interfaces. The scan is read-only.\n");
    wprintf(L"  The default scans both 32-bit and 64-bit registry views.\n");
    wprintf(L"  & \"%ls\" --com-registry\n", program_name);
    wprintf(L"  & \"%ls\" --com-registry --view 64 --json\n", program_name);
    wprintf(L"  & \"%ls\" --com-registry --view both --analysis-json\n\n", program_name);

    wprintf(L"Create or check an archive\n");
    wprintf(L"  Convert an ETL trace to a portable CTRA archive, validate it, or recover readable records.\n");
    wprintf(L"  Run these from the folder containing ComTraceArchive.exe:\n");
    wprintf(L"  & \".\\ComTraceArchive.exe\" capture.etl capture.ctra\n");
    wprintf(L"  & \".\\ComTraceArchive.exe\" --inspect capture.ctra\n");
    wprintf(L"  & \".\\ComTraceArchive.exe\" --recover damaged.ctra\n\n");

    wprintf(L"Search filters (combine as needed)\n");
    wprintf(L"  --com | --ole                 Keep only COM or OLE events; do not combine them\n");
    wprintf(L"  --pid <id>  --tid <id>        Filter by process or thread ID\n");
    wprintf(L"  --provider <guid>             Filter by ETW provider GUID\n");
    wprintf(L"  --event-id <id>               Filter by event ID\n");
    wprintf(L"  --clsid <guid>  --iid <guid>  Filter by COM class or interface GUID\n");
    wprintf(L"  --oid <value>                 Filter by object ID (decimal or 0x hexadecimal)\n");
    wprintf(L"  --lifetime-id <value>         Filter by lifetime object ID\n");
    wprintf(L"  --activity-id <guid>          Filter by activity GUID\n");
    wprintf(L"  --max-events <n>              Limit matches (1 to 10000; default: 100)\n\n");

    wprintf(L"Event property comparisons\n");
    wprintf(L"  --property <name>             Select an event property; use Name[0] for array items\n");
    wprintf(L"  Use exactly one comparison with --property:\n");
    wprintf(L"  --equals <value>              Match an exact value\n");
    wprintf(L"  --contains <text>             Match text or a byte sequence\n");
    wprintf(L"  --greater-than <number>       Match a larger numeric value\n");
    wprintf(L"  --greater-or-equal <number>   Match a numeric value or larger\n");
    wprintf(L"  --less-than <number>          Match a smaller numeric value\n");
    wprintf(L"  --less-or-equal <number>      Match a numeric value or smaller\n\n");

    wprintf(L"Other options\n");
    wprintf(L"  --help                        Show this guide\n");
    wprintf(L"  --version                     Show program version information\n");
    wprintf(L"  --providers                   Check registration of known COM/RPC ETW providers\n");
    wprintf(L"  --self-test                   Run built-in diagnostic checks\n");
    wprintf(L"\nCapture requires permission to start an ETW session. Existing trace files can be inspected without elevation.\n");
    wprintf(L"Provider registration does not guarantee that events were emitted or captured.\n");
    wprintf(L"For step-by-step examples, see docs/USER_GUIDE.md.\n");
}

static int run_self_test(void)
{
    size_t count = ARRAY_COUNT(known_providers);
    size_t index;

    if (count != (size_t)7) {
        fwprintf(stderr, L"Provider catalog size check failed.\n");
        return EXIT_FAILURE;
    }

    for (index = 0U; index < count; ++index) {
        const COMTRACE_PROVIDER *provider = &known_providers[index];
        size_t guid_length;

        if (provider->system_name == NULL ||
            provider->display_name == NULL ||
            provider->guid == NULL) {
            fwprintf(stderr, L"Provider catalog contains a null field.\n");
            return EXIT_FAILURE;
        }

        if (provider->system_name[0] == L'\0' ||
            provider->display_name[0] == L'\0') {
            fwprintf(stderr, L"Provider catalog contains an empty name.\n");
            return EXIT_FAILURE;
        }

        guid_length = wcslen(provider->guid);
        if (guid_length != (size_t)38 ||
            provider->guid[0] != L'{' ||
            provider->guid[guid_length - 1U] != L'}') {
            fwprintf(stderr, L"Provider catalog contains an invalid GUID string.\n");
            return EXIT_FAILURE;
        }
    }

    wprintf(L"ComTrace self-test: PASS\n");
    return EXIT_SUCCESS;
}

static int list_providers(void)
{
    ULONG buffer_size = 0U;
    ULONG status = ERROR_SUCCESS;
    unsigned int attempt;
    PPROVIDER_ENUMERATION_INFO providers = NULL;
    size_t found_count = 0U;
    size_t catalog_index;

    for (attempt = 0U; attempt < 8U; ++attempt) {
        PPROVIDER_ENUMERATION_INFO resized;

        status = TdhEnumerateProviders(providers, &buffer_size);
        if (status != ERROR_INSUFFICIENT_BUFFER) {
            break;
        }

        if (buffer_size == 0U) {
            status = ERROR_INVALID_DATA;
            break;
        }

        if (providers == NULL) {
            resized = (PPROVIDER_ENUMERATION_INFO)HeapAlloc(
                GetProcessHeap(),
                HEAP_ZERO_MEMORY,
                (SIZE_T)buffer_size
            );
        } else {
            resized = (PPROVIDER_ENUMERATION_INFO)HeapReAlloc(
                GetProcessHeap(),
                HEAP_ZERO_MEMORY,
                providers,
                (SIZE_T)buffer_size
            );
        }

        if (resized == NULL) {
            if (providers != NULL) {
                (void)HeapFree(GetProcessHeap(), 0U, providers);
            }

            fwprintf(stderr, L"Unable to allocate provider inventory buffer.\n");
            return EXIT_FAILURE;
        }

        providers = resized;
    }

    if (status != ERROR_SUCCESS || providers == NULL) {
        fwprintf(
            stderr,
            L"TdhEnumerateProviders failed with status %lu.\n",
            (unsigned long)status
        );

        if (providers != NULL) {
            (void)HeapFree(GetProcessHeap(), 0U, providers);
        }

        return EXIT_FAILURE;
    }

    wprintf(L"ComTrace %hs\n", COMTRACE_VERSION_STRING);
    wprintf(L"COM/RPC ETW provider inventory\n");
    wprintf(L"Source: Windows Trace Data Helper\n\n");

    for (catalog_index = 0U;
         catalog_index < ARRAY_COUNT(known_providers);
         ++catalog_index) {
        const COMTRACE_PROVIDER *known = &known_providers[catalog_index];
        int registered = 0;
        ULONG provider_index;

        for (provider_index = 0U;
             provider_index < providers->NumberOfProviders;
             ++provider_index) {
            const TRACE_PROVIDER_INFO *entry =
                &providers->TraceProviderInfoArray[provider_index];
            const wchar_t *actual_name;
            size_t remaining_chars;
            size_t scanned_chars = 0U;

            if (entry->ProviderNameOffset >= buffer_size) {
                continue;
            }

            if (((size_t)entry->ProviderNameOffset % sizeof(wchar_t)) !=
                (size_t)0) {
                continue;
            }

            actual_name = (const wchar_t *)(
                (const BYTE *)providers + entry->ProviderNameOffset
            );

            remaining_chars =
                ((size_t)buffer_size - (size_t)entry->ProviderNameOffset) /
                sizeof(wchar_t);

            while (scanned_chars < remaining_chars &&
                   actual_name[scanned_chars] != L'\0') {
                ++scanned_chars;
            }

            if (scanned_chars == remaining_chars) {
                continue;
            }

            if (_wcsicmp(actual_name, known->system_name) == 0) {
                registered = 1;
                break;
            }
        }

        wprintf(
            L"%ls | %ls | %ls\n",
            known->display_name,
            known->guid,
            registered ? L"registered" : L"not registered"
        );

        if (registered) {
            ++found_count;
        }
    }

    wprintf(
        L"\nFound %zu of %zu known COM/RPC/DDE ETW providers.\n",
        found_count,
        ARRAY_COUNT(known_providers)
    );
    wprintf(
        L"Registration does not establish that events were emitted or captured.\n"
    );

    (void)HeapFree(GetProcessHeap(), 0U, providers);
    return EXIT_SUCCESS;
}

static int parse_decimal_value(
    const wchar_t *text,
    ULONG maximum,
    ULONG *value
)
{
    const wchar_t *cursor;
    wchar_t *end = NULL;
    unsigned long parsed;

    if (text == NULL || text[0] == L'\0' || value == NULL) {
        return 0;
    }

    for (cursor = text; *cursor != L'\0'; ++cursor) {
        if (*cursor < L'0' || *cursor > L'9') {
            return 0;
        }
    }

    errno = 0;
    parsed = wcstoul(text, &end, 10);
    if (errno == ERANGE || end == text || end == NULL ||
        *end != L'\0' || parsed > maximum) {
        return 0;
    }

    *value = (ULONG)parsed;
    return 1;
}

static int parse_uint64_filter(const wchar_t *text, ULONGLONG *value)
{
    wchar_t *end = NULL;
    const wchar_t *digits;
    unsigned long long parsed;
    int base = 10;

    if (text == NULL || value == NULL || text[0] == L'\0' ||
        text[0] == L'-' || text[0] == L'+') {
        return 0;
    }

    digits = text;
    if (text[0] == L'0' && (text[1] == L'x' || text[1] == L'X')) {
        digits += 2;
        base = 16;
        if (digits[0] == L'\0') {
            return 0;
        }
    }

    errno = 0;
    parsed = wcstoull(digits, &end, base);
    if (errno == ERANGE || end == digits || end == NULL || *end != L'\0') {
        return 0;
    }

    *value = (ULONGLONG)parsed;
    return 1;
}


static int parse_decimal_uint64(
    const wchar_t *text,
    ULONGLONG *value
)
{
    const wchar_t *cursor;
    wchar_t *end = NULL;
    unsigned long long parsed;

    if (text == NULL || text[0] == L'\0' || value == NULL) {
        return 0;
    }

    for (cursor = text; *cursor != L'\0'; ++cursor) {
        if (*cursor < L'0' || *cursor > L'9') {
            return 0;
        }
    }

    errno = 0;
    parsed = wcstoull(text, &end, 10);
    if (errno == ERANGE || end == text || end == NULL ||
        *end != L'\0' || parsed == 0ULL) {
        return 0;
    }

    *value = (ULONGLONG)parsed;
    return 1;
}
static int parse_hex_digit(wchar_t character)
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

static int parse_hex_part(
    const wchar_t *text,
    size_t length,
    ULONGLONG *value
)
{
    size_t index;
    ULONGLONG parsed = 0ULL;

    if (text == NULL || value == NULL || length == 0U || length > 16U) {
        return 0;
    }

    for (index = 0U; index < length; ++index) {
        int digit = parse_hex_digit(text[index]);
        if (digit < 0) {
            return 0;
        }
        parsed = (parsed << 4U) | (ULONGLONG)digit;
    }

    *value = parsed;
    return 1;
}

static int parse_guid_filter(const wchar_t *text, GUID *guid)
{
    size_t length;
    size_t start = 0U;
    ULONGLONG value;
    size_t index;

    if (text == NULL || guid == NULL) {
        return 0;
    }

    length = wcslen(text);
    if (length == 38U && text[0] == L'{' && text[37] == L'}') {
        start = 1U;
    } else if (length != 36U) {
        return 0;
    }

    if (text[start + 8U] != L'-' ||
        text[start + 13U] != L'-' ||
        text[start + 18U] != L'-' ||
        text[start + 23U] != L'-') {
        return 0;
    }

    if (!parse_hex_part(text + start, 8U, &value)) {
        return 0;
    }
    guid->Data1 = (ULONG)value;

    if (!parse_hex_part(text + start + 9U, 4U, &value)) {
        return 0;
    }
    guid->Data2 = (USHORT)value;

    if (!parse_hex_part(text + start + 14U, 4U, &value)) {
        return 0;
    }
    guid->Data3 = (USHORT)value;

    if (!parse_hex_part(text + start + 19U, 2U, &value)) {
        return 0;
    }
    guid->Data4[0] = (BYTE)value;

    if (!parse_hex_part(text + start + 21U, 2U, &value)) {
        return 0;
    }
    guid->Data4[1] = (BYTE)value;

    for (index = 0U; index < 6U; ++index) {
        if (!parse_hex_part(text + start + 24U + (index * 2U), 2U, &value)) {
            return 0;
        }
        guid->Data4[index + 2U] = (BYTE)value;
    }

    return 1;
}

static int run_etl_search(int argc, wchar_t **argv)
{
    COMTRACE_ETL_FILTERS filters;
    int index;

    ZeroMemory(&filters, sizeof(filters));
    filters.sample_limit = 100U;

    for (index = 3; index < argc; ++index) {
        const wchar_t *option = argv[index];
        ULONG value;

        if (wcscmp(option, L"--com") == 0) {
            filters.com_only = TRUE;
        } else if (wcscmp(option, L"--ole") == 0) {
            filters.ole_only = TRUE;
        } else if (wcscmp(option, L"--provider") == 0 ||
                   wcscmp(option, L"--event-id") == 0 ||
                   wcscmp(option, L"--pid") == 0 ||
                   wcscmp(option, L"--tid") == 0 ||
                   wcscmp(option, L"--clsid") == 0 ||
                   wcscmp(option, L"--iid") == 0 ||
                   wcscmp(option, L"--activity-id") == 0 ||
                   wcscmp(option, L"--oid") == 0 ||
                   wcscmp(option, L"--lifetime-id") == 0 ||
                   wcscmp(option, L"--property") == 0 ||
                   wcscmp(option, L"--equals") == 0 ||
                   wcscmp(option, L"--contains") == 0 ||
                   wcscmp(option, L"--greater-than") == 0 ||
                   wcscmp(option, L"--greater-or-equal") == 0 ||
                   wcscmp(option, L"--less-than") == 0 ||
                   wcscmp(option, L"--less-or-equal") == 0 ||
                   wcscmp(option, L"--max-events") == 0) {
            const wchar_t *argument;

            if (index + 1 >= argc) {
                fwprintf(stderr, L"Missing value for %ls.\n", option);
                return EXIT_FAILURE;
            }

            argument = argv[++index];

            if (wcscmp(option, L"--provider") == 0) {
                if (!parse_guid_filter(argument, &filters.provider_id)) {
                    fwprintf(stderr, L"Invalid provider GUID.\n");
                    return EXIT_FAILURE;
                }
                filters.has_provider_id = TRUE;
            } else if (wcscmp(option, L"--event-id") == 0) {
                if (!parse_decimal_value(argument, 65535UL, &value)) {
                    fwprintf(stderr, L"Invalid event ID.\n");
                    return EXIT_FAILURE;
                }
                filters.event_id = (USHORT)value;
                filters.has_event_id = TRUE;
            } else if (wcscmp(option, L"--pid") == 0) {
                if (!parse_decimal_value(argument, 0xFFFFFFFFUL, &filters.process_id)) {
                    fwprintf(stderr, L"Invalid process ID.\n");
                    return EXIT_FAILURE;
                }
                filters.has_process_id = TRUE;
            } else if (wcscmp(option, L"--tid") == 0) {
                if (!parse_decimal_value(argument, 0xFFFFFFFFUL, &filters.thread_id)) {
                    fwprintf(stderr, L"Invalid thread ID.\n");
                    return EXIT_FAILURE;
                }
                filters.has_thread_id = TRUE;
            } else if (wcscmp(option, L"--clsid") == 0) {
                if (!parse_guid_filter(argument, &filters.class_id)) {
                    fwprintf(stderr, L"Invalid CLSID.\n");
                    return EXIT_FAILURE;
                }
                filters.has_class_id = TRUE;
            } else if (wcscmp(option, L"--iid") == 0) {
                if (!parse_guid_filter(argument, &filters.interface_id)) {
                    fwprintf(stderr, L"Invalid IID.\n");
                    return EXIT_FAILURE;
                }
                filters.has_interface_id = TRUE;
            } else if (wcscmp(option, L"--activity-id") == 0) {
                if (!parse_guid_filter(argument, &filters.activity_id)) {
                    fwprintf(stderr, L"Invalid Activity ID.\n");
                    return EXIT_FAILURE;
                }
                filters.has_activity_id = TRUE;
            } else if (wcscmp(option, L"--oid") == 0) {
                if (!parse_uint64_filter(argument, &filters.object_id) ||
                    filters.object_id == 0ULL) {
                    fwprintf(stderr, L"Invalid OID. Use decimal or 0x-prefixed hexadecimal.\n");
                    return EXIT_FAILURE;
                }
                filters.has_object_id = TRUE;
            } else if (wcscmp(option, L"--lifetime-id") == 0) {
                if (!parse_uint64_filter(argument, &filters.lifetime_object_id) ||
                    filters.lifetime_object_id == 0ULL) {
                    fwprintf(stderr, L"Invalid lifetime object ID.\n");
                    return EXIT_FAILURE;
                }
                filters.has_lifetime_object_id = TRUE;
            } else if (wcscmp(option, L"--property") == 0) {
                const wchar_t *open_bracket;
                const wchar_t *close_bracket;

                if (filters.has_property_name || argument[0] == L'\0') {
                    fwprintf(stderr, L"Invalid or repeated property name.\n");
                    return EXIT_FAILURE;
                }

                open_bracket = wcschr(argument, L'[');
                if (open_bracket != NULL) {
                    wchar_t index_text[16];
                    const wchar_t *suffix;
                    size_t name_length = (size_t)(open_bracket - argument);
                    size_t index_length;
                    size_t suffix_length = 0U;

                    close_bracket = wcschr(open_bracket + 1, L']');
                    suffix = close_bracket == NULL ? NULL : close_bracket + 1;
                    if (name_length == 0U ||
                        open_bracket[-1] == L'.' ||
                        close_bracket == NULL ||
                        wcschr(close_bracket + 1, L'[') != NULL ||
                        (suffix[0] != L'\0' && suffix[0] != L'.') ||
                        (suffix[0] == L'.' && suffix[1] == L'\0')) {
                        fwprintf(stderr, L"Invalid property array selector.\n");
                        return EXIT_FAILURE;
                    }

                    if (suffix[0] == L'.') {
                        const wchar_t *component;

                        suffix_length = wcslen(suffix);
                        filters.property_index_on_struct = TRUE;
                        for (component = argument;
                             component < open_bracket;
                             ++component) {
                            if (*component == L'.') {
                                ++filters.property_index_component;
                            }
                        }
                    }

                    if (name_length + suffix_length >= _countof(filters.property_name)) {
                        fwprintf(stderr, L"Invalid property name.\n");
                        return EXIT_FAILURE;
                    }

                    index_length = (size_t)(close_bracket - open_bracket - 1);
                    if (index_length == 0U ||
                        index_length >= _countof(index_text)) {
                        fwprintf(stderr, L"Invalid property array index.\n");
                        return EXIT_FAILURE;
                    }

                    CopyMemory(index_text, open_bracket + 1,
                        index_length * sizeof(wchar_t));
                    index_text[index_length] = L'\0';

                    CopyMemory(
                        filters.property_name,
                        argument,
                        name_length * sizeof(wchar_t)
                    );
                    if (suffix_length != 0U) {
                        CopyMemory(
                            filters.property_name + name_length,
                            suffix,
                            (suffix_length + 1U) * sizeof(wchar_t)
                        );
                    } else {
                        filters.property_name[name_length] = L'\0';
                    }

                    if (!parse_decimal_value(index_text, 4095UL,
                            &filters.property_index)) {
                        fwprintf(stderr, L"Invalid property array index. Use 0 to 4095.\n");
                        return EXIT_FAILURE;
                    }
                    filters.has_property_index = TRUE;
                } else if (wcslen(argument) >= _countof(filters.property_name) ||
                    wcscpy_s(
                        filters.property_name,
                        _countof(filters.property_name),
                        argument
                    ) != 0) {
                    fwprintf(stderr, L"Invalid property name.\n");
                    return EXIT_FAILURE;
                }

                filters.has_property_name = TRUE;
            } else if (wcscmp(option, L"--equals") == 0 ||
                       wcscmp(option, L"--contains") == 0 ||
                       wcscmp(option, L"--greater-than") == 0 ||
                       wcscmp(option, L"--greater-or-equal") == 0 ||
                       wcscmp(option, L"--less-than") == 0 ||
                       wcscmp(option, L"--less-or-equal") == 0) {
                if (filters.has_property_value ||
                    argument[0] == L'\0' ||
                    wcslen(argument) >= _countof(filters.property_value) ||
                    wcscpy_s(filters.property_value, _countof(filters.property_value), argument) != 0) {
                    fwprintf(stderr, L"Invalid or repeated property comparison value.\n");
                    return EXIT_FAILURE;
                }
                filters.has_property_value = TRUE;
                if (wcscmp(option, L"--contains") == 0) {
                    filters.property_match_mode = COMTRACE_PROPERTY_MATCH_CONTAINS;
                } else if (wcscmp(option, L"--greater-than") == 0) {
                    filters.property_match_mode = COMTRACE_PROPERTY_MATCH_GREATER_THAN;
                } else if (wcscmp(option, L"--greater-or-equal") == 0) {
                    filters.property_match_mode = COMTRACE_PROPERTY_MATCH_GREATER_OR_EQUAL;
                } else if (wcscmp(option, L"--less-than") == 0) {
                    filters.property_match_mode = COMTRACE_PROPERTY_MATCH_LESS_THAN;
                } else if (wcscmp(option, L"--less-or-equal") == 0) {
                    filters.property_match_mode = COMTRACE_PROPERTY_MATCH_LESS_OR_EQUAL;
                } else {
                    filters.property_match_mode = COMTRACE_PROPERTY_MATCH_EQUALS;
                }
            } else {
                if (!parse_decimal_value(argument, 10000UL, &filters.sample_limit) ||
                    filters.sample_limit == 0U) {
                    fwprintf(stderr, L"Invalid max-events value. Use 1 to 10000.\n");
                    return EXIT_FAILURE;
                }
            }
        } else {
            fwprintf(stderr, L"Unknown search option: %ls\n", option);
            return EXIT_FAILURE;
        }
    }

    if (filters.has_property_name != filters.has_property_value) {
        fwprintf(stderr, L"Use --property with exactly one comparison operator.\n");
        return EXIT_FAILURE;
    }

    if (filters.com_only && filters.ole_only) {
        fwprintf(stderr, L"Use either --com or --ole, not both.\n");
        return EXIT_FAILURE;
    }

    return comtrace_search_etl(argv[2], &filters);
}

static const wchar_t *trace_compare_status_name(
    COMTRACE_TRACE_COMPARE_STATUS status
)
{
    switch (status) {
    case COMTRACE_TRACE_COMPARE_SUCCESS:
        return L"success";
    case COMTRACE_TRACE_COMPARE_INVALID_ARGUMENT:
        return L"invalid argument";
    case COMTRACE_TRACE_COMPARE_UNSUPPORTED_FORMAT:
        return L"unsupported file format";
    case COMTRACE_TRACE_COMPARE_ETL_OPEN_FAILED:
        return L"ETL open failed";
    case COMTRACE_TRACE_COMPARE_ETL_PROCESS_FAILED:
        return L"ETL processing failed";
    case COMTRACE_TRACE_COMPARE_ARCHIVE_FAILED:
        return L"CTRA read failed";
    case COMTRACE_TRACE_COMPARE_CATALOG_FAILED:
        return L"event catalog update failed";
    case COMTRACE_TRACE_COMPARE_ALLOCATION_FAILED:
        return L"memory allocation failed";
    case COMTRACE_TRACE_COMPARE_COUNT_OVERFLOW:
        return L"counter overflow";
    default:
        return L"unknown comparison error";
    }
}

static char *wide_to_utf8(const wchar_t *value);

static const char *trace_source_kind(const wchar_t *path)
{
    const wchar_t *extension = wcsrchr(path, L'.');
    if (extension != NULL && _wcsicmp(extension, L".etl") == 0) return "etl";
    if (extension != NULL && _wcsicmp(extension, L".ctra") == 0) return "ctra";
    return "other";
}

static int run_trace_comparison(
    const wchar_t *left_path,
    const wchar_t *right_path,
    int json_output,
    int analysis_json
)
{
    COMTRACE_TRACE_COMPARISON comparison;
    COMTRACE_TRACE_COMPARE_STATUS status;

    ZeroMemory(&comparison, sizeof(comparison));

    status = comtrace_trace_compare(left_path, right_path, &comparison);
    if (status != COMTRACE_TRACE_COMPARE_SUCCESS) {
        fwprintf(
            stderr,
            L"Trace comparison failed: %ls.\n",
            trace_compare_status_name(status)
        );
        return EXIT_FAILURE;
    }

    if (analysis_json) {
        COMTRACE_ANALYSIS_DOCUMENT document;
        COMTRACE_ANALYSIS_SOURCE_INPUT left_source, right_source;
        COMTRACE_ANALYSIS_STATUS analysis_status;
        FILETIME file_time;
        ULARGE_INTEGER timestamp;
        char *left_utf8 = wide_to_utf8(left_path);
        char *right_utf8 = wide_to_utf8(right_path);
        char *json = NULL;
        size_t json_length = 0U;

        if (left_utf8 == NULL || right_utf8 == NULL) {
            free(left_utf8);
            free(right_utf8);
            comtrace_trace_comparison_destroy(&comparison);
            fwprintf(stderr, L"Could not convert trace paths to UTF-8.\n");
            return EXIT_FAILURE;
        }
        comtrace_analysis_document_init(&document);
        GetSystemTimeAsFileTime(&file_time);
        timestamp.LowPart = file_time.dwLowDateTime;
        timestamp.HighPart = file_time.dwHighDateTime;
        analysis_status = comtrace_analysis_document_set_metadata(
            &document, "trace-comparison", (long long)timestamp.QuadPart, "file_time");
        left_source.source_id = "left-trace";
        left_source.kind = trace_source_kind(left_path);
        left_source.locator = left_utf8;
        right_source.source_id = "right-trace";
        right_source.kind = trace_source_kind(right_path);
        right_source.locator = right_utf8;
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_document_add_source(&document, &left_source);
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_document_add_source(&document, &right_source);
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_add_trace_comparison(
                &document, &comparison, left_source.source_id, right_source.source_id);
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_document_to_json(
                &document, &json, &json_length);
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS) {
            if (fwrite(json, 1U, json_length, stdout) == json_length &&
                fputc('\n', stdout) != EOF) {
                comtrace_analysis_json_free(json);
                comtrace_analysis_document_destroy(&document);
                free(left_utf8);
                free(right_utf8);
                comtrace_trace_comparison_destroy(&comparison);
                return EXIT_SUCCESS;
            }
            fwprintf(stderr, L"Failed to write analysis JSON.\n");
        } else {
            fwprintf(stderr, L"Could not create analysis document (status=%u).\n",
                (unsigned int)analysis_status);
        }
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
        free(left_utf8);
        free(right_utf8);
        comtrace_trace_comparison_destroy(&comparison);
        return EXIT_FAILURE;
    }
    if (json_output) {
        comtrace_trace_comparison_write_json(&comparison, left_path, right_path);
    } else {
        comtrace_trace_comparison_write_text(&comparison);
    }

    comtrace_trace_comparison_destroy(&comparison);
    return EXIT_SUCCESS;
}



static const wchar_t *pe_status_name(COMTRACE_PE_STATUS status)
{
    switch (status) {
    case COMTRACE_PE_SUCCESS: return L"success";
    case COMTRACE_PE_INVALID_ARGUMENT: return L"invalid argument";
    case COMTRACE_PE_INVALID_IMAGE: return L"invalid PE image";
    case COMTRACE_PE_UNSUPPORTED_IMAGE: return L"unsupported PE image";
    case COMTRACE_PE_ALLOCATION_FAILED: return L"memory allocation failed";
    case COMTRACE_PE_IO_ERROR: return L"file I/O error";
    default: return L"unknown PE inspection error";
    }
}

static char *wide_to_utf8(const wchar_t *value)
{
    int required;
    char *result;
    if (value == NULL) return NULL;
    required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        value, -1, NULL, 0, NULL, NULL);
    if (required <= 0) return NULL;
    result = (char *)malloc((size_t)required);
    if (result == NULL) return NULL;
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        value, -1, result, required, NULL, NULL) != required) {
        free(result);
        return NULL;
    }
    return result;
}


static wchar_t *utf8_to_wide(const char *value)
{
    int required;
    wchar_t *result;
    if (value == NULL) return NULL;
    required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value, -1, NULL, 0);
    if (required <= 0) return NULL;
    result = (wchar_t *)malloc((size_t)required * sizeof(*result));
    if (result == NULL) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value, -1, result, required) != required) {
        free(result);
        return NULL;
    }
    return result;
}

static int run_pe_inspection(const wchar_t *path, int json_output)
{
    COMTRACE_PE_IMAGE image;
    COMTRACE_PE_STATUS pe_status;
    char *utf8_path = NULL;
    size_t index;
    int result = EXIT_FAILURE;

    ZeroMemory(&image, sizeof(image));
    pe_status = comtrace_pe_inspect_file(path, &image);
    if (pe_status != COMTRACE_PE_SUCCESS) {
        fwprintf(stderr, L"PE inspection failed: %ls.\n", pe_status_name(pe_status));
        return EXIT_FAILURE;
    }

    utf8_path = wide_to_utf8(path);
    if (utf8_path == NULL) {
        fwprintf(stderr, L"Could not convert the input path to UTF-8.\n");
        goto cleanup;
    }

    if (json_output) {
        COMTRACE_ANALYSIS_DOCUMENT document;
        COMTRACE_ANALYSIS_SOURCE_INPUT source;
        COMTRACE_ANALYSIS_STATUS analysis_status;
        FILETIME file_time;
        ULARGE_INTEGER timestamp;
        char *json = NULL;
        size_t json_length = 0U;

        comtrace_analysis_document_init(&document);
        GetSystemTimeAsFileTime(&file_time);
        timestamp.LowPart = file_time.dwLowDateTime;
        timestamp.HighPart = file_time.dwHighDateTime;
        analysis_status = comtrace_analysis_document_set_metadata(
            &document, "pe-inspection", (long long)timestamp.QuadPart, "file_time");
        source.source_id = "pe-source";
        source.kind = "pe";
        source.locator = utf8_path;
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_document_add_source(&document, &source);
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_add_pe_image(
                &document, &image, utf8_path, source.source_id);
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_document_to_json(
                &document, &json, &json_length);
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS) {
            if (fwrite(json, 1U, json_length, stdout) == json_length &&
                fputc('\n', stdout) != EOF) result = EXIT_SUCCESS;
            else fwprintf(stderr, L"Failed to write analysis JSON.\n");
        } else {
            fwprintf(stderr, L"Could not create analysis document (status=%u).\n",
                (unsigned int)analysis_status);
        }
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
    } else {
        wprintf(L"PE image: %ls\n", path);
        wprintf(L"  Architecture: %hs\n", image.architecture);
        wprintf(L"  Machine: 0x%04X\n", (unsigned int)image.machine);
        wprintf(L"  Image base: 0x%llX\n", (unsigned long long)image.image_base);
        wprintf(L"  Entry point RVA: 0x%08X\n", image.entry_point_rva);
        wprintf(L"  Image size: %u bytes\n", image.size_of_image);
        wprintf(L"  Sections: %zu\n", image.section_count_owned);
        for (index = 0U; index < image.section_count_owned; ++index) {
            const COMTRACE_PE_SECTION *section = &image.sections[index];
            wprintf(L"    %hs RVA=0x%08X virtual=%u raw=%u characteristics=0x%08X\n",
                section->name, section->virtual_address, section->virtual_size,
                section->raw_size, section->characteristics);
        }

        wprintf(L"  Resources: %zu\n", image.resource_count);
        for (index = 0U; index < image.resource_count; ++index) {
            const COMTRACE_PE_RESOURCE *item = &image.resources[index];
            wchar_t *type_name = utf8_to_wide(item->type_name);
            wchar_t *name = utf8_to_wide(item->name);
            wchar_t *language = utf8_to_wide(item->language_name);
            wprintf(L"    %ls / %ls / %ls RVA=0x%08X size=%u code_page=%u\n",
                type_name != NULL ? type_name : L"(invalid type name)",
                name != NULL ? name : L"(invalid resource name)",
                language != NULL ? language : L"(invalid language name)",
                item->data_rva, item->data_size, item->code_page);
            if (item->is_manifest) {
                size_t manifest_length = item->manifest_text != NULL ?
                    strlen(item->manifest_text) : 0U;
                wprintf(L"      Manifest: %ls (%zu UTF-8 bytes)\n",
                    item->manifest_text != NULL ? L"decoded" : L"not decoded",
                    manifest_length);
            }
            free(type_name);
            free(name);
            free(language);
        }
        if (image.has_tls_directory) {
            wprintf(L"  TLS directory: start=0x%llX end=0x%llX index=0x%llX zero_fill=%u characteristics=0x%08X\n",
                (unsigned long long)image.tls_start_raw_data_va,
                (unsigned long long)image.tls_end_raw_data_va,
                (unsigned long long)image.tls_index_va,
                image.tls_zero_fill_size, image.tls_characteristics);
            wprintf(L"  TLS callbacks: %zu\n", image.tls_callback_count);
            for (index = 0U; index < image.tls_callback_count; ++index)
                wprintf(L"    RVA=0x%08X\n", image.tls_callbacks[index].rva);
        }
        if (image.has_load_config) {
            const COMTRACE_PE_LOAD_CONFIG *config = &image.load_config;
            wprintf(L"  Load configuration: size=%u\n", config->declared_size);
            if (config->declared_size >= 12U)
                wprintf(L"    Version=%u.%u timestamp=%u\n",
                    config->major_version, config->minor_version, config->timestamp);
            if (config->declared_size >= (image.is_64_bit ? 96U : 64U))
                wprintf(L"    Security cookie VA: 0x%llX\n",
                    (unsigned long long)config->security_cookie_va);
            if (config->declared_size >= (image.is_64_bit ? 148U : 92U))
                wprintf(L"    Guard flags: 0x%08X\n", config->guard_flags);
        }
        wprintf(L"  Debug entries: %zu\n", image.debug_entry_count);
        for (index = 0U; index < image.debug_entry_count; ++index) {
            const COMTRACE_PE_DEBUG_ENTRY *item = &image.debug_entries[index];
            wprintf(L"    Type=%u timestamp=%u data_size=%u\n",
                item->type, item->timestamp, item->data_size);
            if (item->has_pdb_info) {
                wchar_t *pdb_path = utf8_to_wide(item->pdb_path);
                wprintf(L"      PDB GUID=%hs age=%u path=%ls\n",
                    item->pdb_guid, item->pdb_age,
                    pdb_path != NULL ? pdb_path : L"(unavailable UTF-8 path)");
                free(pdb_path);
            }
        }

        wprintf(L"  Imports: %zu\n", image.import_count);
        for (index = 0U; index < image.import_count; ++index) {
            const COMTRACE_PE_IMPORT *item = &image.imports[index];
            if (item->by_ordinal)
                wprintf(L"    %hs!#%u%ls\n", item->module_name,
                    (unsigned int)item->ordinal,
                    item->is_delay_import ? L" (delay-load)" : L"");
            else
                wprintf(L"    %hs!%hs%ls\n", item->module_name,
                    item->symbol_name != NULL ? item->symbol_name : "",
                    item->is_delay_import ? L" (delay-load)" : L"");
        }
        wprintf(L"  Exports: %zu\n", image.export_count);
        for (index = 0U; index < image.export_count; ++index) {
            const COMTRACE_PE_EXPORT *item = &image.exports[index];
            wprintf(L"    Ordinal %u RVA=0x%08X %hs%ls%hs\n",
                item->ordinal, item->function_rva,
                item->name != NULL ? item->name : "(ordinal only)",
                item->forwarder != NULL ? L" -> " : L"",
                item->forwarder != NULL ? item->forwarder : "");
        }
        result = EXIT_SUCCESS;
    }

cleanup:
    free(utf8_path);
    comtrace_pe_image_destroy(&image);
    return result;
}


static int write_registry_analysis_json(
    const COMTRACE_COM_REGISTRY_CATALOG *catalog,
    ULONG views,
    COMTRACE_COM_REGISTRY_STATUS scan_status
)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT source;
    COMTRACE_ANALYSIS_SOURCE_DETAILS source_details;
    COMTRACE_ANALYSIS_PROPERTY_INPUT source_metadata[6];
    COMTRACE_ANALYSIS_STATUS analysis_status;
    char registry_view[8];
    char registry_errors[32];
    char truncated_values[32];
    char roots_scanned[32];
    char roots_missing[32];
    const char *scan_status_text;
    FILETIME file_time;
    ULARGE_INTEGER timestamp;
    char *json = NULL;
    size_t json_length = 0U;
    int result = EXIT_FAILURE;

    comtrace_analysis_document_init(&document);
    GetSystemTimeAsFileTime(&file_time);
    timestamp.LowPart = file_time.dwLowDateTime;
    timestamp.HighPart = file_time.dwHighDateTime;
    analysis_status = comtrace_analysis_document_set_metadata(
        &document, "com-registry-inspection", (long long)timestamp.QuadPart, "file_time");
    source.source_id = "registry-source";
    source.kind = "registry";
    source.locator = "Windows COM registry";
    if (views == COMTRACE_COM_REGISTRY_VIEW_32) strcpy_s(registry_view, sizeof(registry_view), "32");
    else if (views == COMTRACE_COM_REGISTRY_VIEW_64) strcpy_s(registry_view, sizeof(registry_view), "64");
    else strcpy_s(registry_view, sizeof(registry_view), "both");
    if (snprintf(registry_errors, sizeof(registry_errors), "%lu", (unsigned long)catalog->registry_errors) < 0 ||
        snprintf(truncated_values, sizeof(truncated_values), "%lu", (unsigned long)catalog->truncated_values) < 0 ||
        snprintf(roots_scanned, sizeof(roots_scanned), "%lu", (unsigned long)catalog->roots_scanned) < 0 ||
        snprintf(roots_missing, sizeof(roots_missing), "%lu", (unsigned long)catalog->roots_missing) < 0) {
        comtrace_analysis_document_destroy(&document);
        return EXIT_FAILURE;
    }
    scan_status_text = scan_status == COMTRACE_COM_REGISTRY_PARTIAL ? "partial" : "complete";
    source_metadata[0].key = "registry_view";
    source_metadata[0].value = registry_view;
    source_metadata[1].key = "registry_errors";
    source_metadata[1].value = registry_errors;
    source_metadata[2].key = "truncated_values";
    source_metadata[2].value = truncated_values;
    source_metadata[3].key = "roots_scanned";
    source_metadata[3].value = roots_scanned;
    source_metadata[4].key = "roots_missing";
    source_metadata[4].value = roots_missing;
    source_metadata[5].key = "scan_status";
    source_metadata[5].value = scan_status_text;
    source_details.content_hash_algorithm = NULL;
    source_details.content_hash_value = NULL;
    source_details.architecture = NULL;
    source_details.metadata = source_metadata;
    source_details.metadata_count = ARRAY_COUNT(source_metadata);
    if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
        analysis_status = comtrace_analysis_document_add_source(&document, &source);
    if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
        analysis_status = comtrace_analysis_document_set_source_details(
            &document, source.source_id, &source_details);
    if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
        analysis_status = comtrace_analysis_add_registry_catalog(
            &document, catalog, source.source_id);
    if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
        analysis_status = comtrace_analysis_document_validate(&document);
    if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
        analysis_status = comtrace_analysis_document_to_json(&document, &json, &json_length);

    if (analysis_status == COMTRACE_ANALYSIS_SUCCESS) {
        if (fwrite(json, 1U, json_length, stdout) == json_length &&
            fputc('\n', stdout) != EOF) result = EXIT_SUCCESS;
        else fwprintf(stderr, L"Failed to write COM registry analysis JSON.\n");
    } else {
        fwprintf(stderr, L"Could not create COM registry analysis document (status=%u).\n",
            (unsigned int)analysis_status);
    }

    comtrace_analysis_json_free(json);
    comtrace_analysis_document_destroy(&document);
    return result;
}

static int run_com_registry(int argc, wchar_t **argv)
{
    COMTRACE_COM_REGISTRY_CATALOG catalog;
    COMTRACE_COM_REGISTRY_STATUS status;
    ULONG views = COMTRACE_COM_REGISTRY_VIEW_BOTH;
    int json_output = 0;
    int analysis_json_output = 0;
    int index;

    for (index = 2; index < argc; ++index) {
        if (wcscmp(argv[index], L"--json") == 0) {
            if (json_output || analysis_json_output) {
                print_usage(argv[0]);
                return EXIT_FAILURE;
            }
            json_output = 1;
        } else if (wcscmp(argv[index], L"--analysis-json") == 0) {
            if (json_output || analysis_json_output) {
                print_usage(argv[0]);
                return EXIT_FAILURE;
            }
            analysis_json_output = 1;
        } else if (wcscmp(argv[index], L"--view") == 0 && index + 1 < argc) {
            ++index;
            if (wcscmp(argv[index], L"32") == 0) {
                views = COMTRACE_COM_REGISTRY_VIEW_32;
            } else if (wcscmp(argv[index], L"64") == 0) {
                views = COMTRACE_COM_REGISTRY_VIEW_64;
            } else if (wcscmp(argv[index], L"both") == 0) {
                views = COMTRACE_COM_REGISTRY_VIEW_BOTH;
            } else {
                print_usage(argv[0]);
                return EXIT_FAILURE;
            }
        } else {
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    comtrace_com_registry_catalog_init(&catalog);
    status = comtrace_com_registry_catalog_scan(&catalog, views);
    if (status == COMTRACE_COM_REGISTRY_ALLOCATION_FAILED ||
        status == COMTRACE_COM_REGISTRY_INVALID_ARGUMENT) {
        fwprintf(stderr, L"COM registry scan failed (status=%u).\n", (unsigned int)status);
        comtrace_com_registry_catalog_destroy(&catalog);
        return EXIT_FAILURE;
    }

    if (analysis_json_output) {
        int export_result = write_registry_analysis_json(&catalog, views, status);
        if (status == COMTRACE_COM_REGISTRY_PARTIAL) {
            fwprintf(stderr, L"Warning: COM registry inventory is partial; inspect registry_errors and truncated_values.\n");
        }
        comtrace_com_registry_catalog_destroy(&catalog);
        return export_result;
    }
    if (json_output) {
        comtrace_com_registry_catalog_write_json(&catalog);
    } else {
        comtrace_com_registry_catalog_write_text(&catalog);
    }

    if (status == COMTRACE_COM_REGISTRY_PARTIAL) {
        fwprintf(stderr, L"Warning: COM registry inventory is partial; inspect registry_errors and truncated_values.\n");
    }
    comtrace_com_registry_catalog_destroy(&catalog);
    return EXIT_SUCCESS;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc == 1) {
        print_usage(argv[0]);
        return EXIT_SUCCESS;
    }

    if ((argc == 3 || argc == 4) && wcscmp(argv[1], L"--inspect-pe") == 0) {
        int json_output = argc == 4 && wcscmp(argv[3], L"--json") == 0;
        if (argc == 4 && !json_output) {
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
        return run_pe_inspection(argv[2], json_output);
    }

    if (argc >= 2 && wcscmp(argv[1], L"--com-registry") == 0) {
        return run_com_registry(argc, argv);
    }

    if (argc >= 3 && wcscmp(argv[1], L"--search") == 0) {
        return run_etl_search(argc, argv);
    }

    if ((argc == 4 || argc == 5) && wcscmp(argv[1], L"--compare") == 0) {
        int json_output = argc == 5 && wcscmp(argv[4], L"--json") == 0;
        int analysis_json = argc == 5 && wcscmp(argv[4], L"--analysis-json") == 0;

        if (argc == 5 && !json_output && !analysis_json) {
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }

        return run_trace_comparison(argv[2], argv[3], json_output, analysis_json);
    }

    if (argc >= 3 && wcscmp(argv[1], L"--inspect") == 0) {
        const wchar_t *pe_image_path = NULL;
        BOOL analysis_json = FALSE;
        BOOL pe_image_seen = FALSE;
        BOOL process_id_seen = FALSE;
        BOOL generation_seen = FALSE;
        DWORD process_id = 0U;
        ULONGLONG process_generation = 0ULL;
        int option_index;

        if (argc == 3)
            return comtrace_inspect_etl(argv[2], L"100");

        if (argc == 4 &&
            wcscmp(argv[3], L"--analysis-json") != 0 &&
            wcscmp(argv[3], L"--pe-image") != 0 &&
            wcscmp(argv[3], L"--pid") != 0 &&
            wcscmp(argv[3], L"--generation") != 0) {
            return comtrace_inspect_etl(argv[2], argv[3]);
        }

        for (option_index = 3; option_index < argc; ++option_index) {
            if (wcscmp(argv[option_index], L"--analysis-json") == 0) {
                if (analysis_json) {
                    fwprintf(stderr, L"Repeated --analysis-json option.\n");
                    return EXIT_FAILURE;
                }
                analysis_json = TRUE;
            } else if (wcscmp(argv[option_index], L"--pe-image") == 0) {
                if (pe_image_seen || option_index + 1 >= argc ||
                    argv[option_index + 1][0] == L'\0' ||
                    wcsncmp(argv[option_index + 1], L"--", 2U) == 0) {
                    fwprintf(stderr, L"--pe-image requires exactly one non-empty path.\n");
                    return EXIT_FAILURE;
                }
                pe_image_seen = TRUE;
                pe_image_path = argv[++option_index];
            } else if (wcscmp(argv[option_index], L"--pid") == 0) {
                ULONG parsed_process_id = 0U;
                if (process_id_seen || option_index + 1 >= argc ||
                    !parse_decimal_value(argv[option_index + 1], 0xFFFFFFFFUL, &parsed_process_id) ||
                    parsed_process_id == 0U) {
                    fwprintf(stderr, L"--pid requires one non-zero decimal process ID.\n");
                    return EXIT_FAILURE;
                }
                process_id_seen = TRUE;
                process_id = (DWORD)parsed_process_id;
                ++option_index;
            } else if (wcscmp(argv[option_index], L"--generation") == 0) {
                if (generation_seen || option_index + 1 >= argc ||
                    !parse_decimal_uint64(argv[option_index + 1], &process_generation)) {
                    fwprintf(stderr, L"--generation requires one non-zero decimal process generation.\n");
                    return EXIT_FAILURE;
                }
                generation_seen = TRUE;
                ++option_index;
            } else {
                fwprintf(stderr, L"Unknown --inspect option: %ls\n", argv[option_index]);
                return EXIT_FAILURE;
            }
        }

        if (pe_image_seen) {
            if (!analysis_json || !process_id_seen || !generation_seen) {
                fwprintf(stderr, L"--pe-image requires --analysis-json, --pid, and --generation.\n");
                return EXIT_FAILURE;
            }
            return comtrace_inspect_etl_analysis_json_with_pe(
                argv[2], pe_image_path, process_id, process_generation);
        }

        if (process_id_seen || generation_seen) {
            fwprintf(stderr, L"--pid and --generation can only be used with --pe-image.\n");
            return EXIT_FAILURE;
        }

        if (analysis_json)
            return comtrace_inspect_etl_analysis_json(argv[2]);

        print_usage(argv[0]);
        return EXIT_FAILURE;
    }
    if (argc == 4 && wcscmp(argv[1], L"--capture") == 0) {
        return comtrace_capture_com_perf(argv[2], argv[3]);
    }

    if (argc == 2) {
        if (wcscmp(argv[1], L"--help") == 0) {
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        }

        if (wcscmp(argv[1], L"--version") == 0) {
            wprintf(L"ComTrace %hs\n", COMTRACE_VERSION_STRING);
            return EXIT_SUCCESS;
        }

        if (wcscmp(argv[1], L"--self-test") == 0) {
            return run_self_test();
        }

        if (wcscmp(argv[1], L"--providers") == 0) {
            return list_providers();
        }
    }

    print_usage(argv[0]);
    return EXIT_FAILURE;
}