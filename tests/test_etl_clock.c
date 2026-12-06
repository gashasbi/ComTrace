#include "etl_clock.h"

#include <stdio.h>
#include <string.h>
#include <wchar.h>

int main(void)
{
    static const struct {
        unsigned long value;
        const char *domain;
        const wchar_t *display_name;
    } cases[] = {
        { 0UL, "unknown", L"Unknown" },
        { 1UL, "etw_qpc", L"QPC" },
        { 2UL, "system_time", L"System timer" },
        { 3UL, "etw_cpu_cycle", L"CPU cycle" },
        { 4UL, "unknown", L"Unknown" }
    };
    size_t index;
    for (index = 0U; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        if (strcmp(comtrace_etl_clock_domain(cases[index].value), cases[index].domain) != 0 ||
            wcscmp(comtrace_etl_clock_display_name(cases[index].value),
                cases[index].display_name) != 0) {
            fprintf(stderr, "ETL clock mapping failed for value %lu.\n", cases[index].value);
            return 1;
        }
    }
    puts("ETL clock mapping tests passed");
    return 0;
}
