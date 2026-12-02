#ifndef COMTRACE_PE_INSPECT_H
#define COMTRACE_PE_INSPECT_H

#include <stddef.h>
#include <stdint.h>
#include <windows.h>

typedef enum {
    COMTRACE_PE_SUCCESS = 0,
    COMTRACE_PE_INVALID_ARGUMENT,
    COMTRACE_PE_INVALID_IMAGE,
    COMTRACE_PE_UNSUPPORTED_IMAGE,
    COMTRACE_PE_ALLOCATION_FAILED,
    COMTRACE_PE_IO_ERROR
} COMTRACE_PE_STATUS;

typedef struct {
    char name[9];
    uint32_t virtual_address;
    uint32_t virtual_size;
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t characteristics;
} COMTRACE_PE_SECTION;

typedef struct {
    char *module_name;
    char *symbol_name;
    uint16_t ordinal;
    int by_ordinal;
    int is_delay_import;
} COMTRACE_PE_IMPORT;

typedef struct {
    char *name;
    char *forwarder;
    uint32_t ordinal;
    uint32_t function_rva;
} COMTRACE_PE_EXPORT;

typedef struct {
    uint16_t machine;
    uint16_t characteristics;
    uint16_t section_count;
    uint32_t timestamp;
    uint32_t entry_point_rva;
    uint64_t image_base;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t checksum;
    int is_64_bit;
    char architecture[16];
    COMTRACE_PE_SECTION *sections;
    size_t section_count_owned;
    COMTRACE_PE_IMPORT *imports;
    size_t import_count;
    COMTRACE_PE_EXPORT *exports;
    size_t export_count;
} COMTRACE_PE_IMAGE;

COMTRACE_PE_STATUS comtrace_pe_inspect_buffer(
    const void *data,
    size_t size,
    COMTRACE_PE_IMAGE *image
);

COMTRACE_PE_STATUS comtrace_pe_inspect_file(
    const wchar_t *path,
    COMTRACE_PE_IMAGE *image
);

void comtrace_pe_image_destroy(COMTRACE_PE_IMAGE *image);

#endif
