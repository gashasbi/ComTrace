#include "etl_clock.h"

const char *comtrace_etl_clock_domain(unsigned long clock_type)
{
    switch (clock_type) {
    case 1UL: return "etw_qpc";
    case 2UL: return "system_time";
    case 3UL: return "etw_cpu_cycle";
    default: return "unknown";
    }
}

const wchar_t *comtrace_etl_clock_display_name(unsigned long clock_type)
{
    switch (clock_type) {
    case 1UL: return L"QPC";
    case 2UL: return L"System timer";
    case 3UL: return L"CPU cycle";
    default: return L"Unknown";
    }
}
