#ifndef COMTRACE_ETL_CLOCK_H
#define COMTRACE_ETL_CLOCK_H

#include <wchar.h>

const char *comtrace_etl_clock_domain(unsigned long clock_type);
const wchar_t *comtrace_etl_clock_display_name(unsigned long clock_type);

#endif
