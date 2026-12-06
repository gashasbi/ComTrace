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
    uint32_t virtual_address;
    uint32_t size;
} COMTRACE_PE_DATA_DIRECTORY;

typedef struct {
    char *type_name;
    char *name;
    char *language_name;
    uint32_t language_id;
    int has_language_id;
    uint32_t data_rva;
    uint32_t data_size;
    uint32_t code_page;
    int is_manifest;
    char *manifest_text;
} COMTRACE_PE_RESOURCE;

typedef struct {
    uint32_t rva;
} COMTRACE_PE_TLS_CALLBACK;

typedef struct {
    uint32_t declared_size;
    uint32_t timestamp;
    uint16_t major_version;
    uint16_t minor_version;
    uint64_t security_cookie_va;
    uint64_t seh_handler_table_va;
    uint64_t seh_handler_count;
    uint64_t guard_cf_check_va;
    uint64_t guard_cf_dispatch_va;
    uint64_t guard_cf_function_table_va;
    uint64_t guard_cf_function_count;
    uint32_t guard_flags;
} COMTRACE_PE_LOAD_CONFIG;

typedef struct {
    uint32_t type;
    uint32_t data_size;
    uint32_t data_rva;
    uint32_t data_offset;
    uint32_t timestamp;
    uint16_t major_version;
    uint16_t minor_version;
    char *pdb_path;
    char pdb_guid[37];
    uint32_t pdb_age;
    int has_pdb_info;
} COMTRACE_PE_DEBUG_ENTRY;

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
    COMTRACE_PE_RESOURCE *resources;
    size_t resource_count;
    COMTRACE_PE_TLS_CALLBACK *tls_callbacks;
    size_t tls_callback_count;
    int has_tls_directory;
    uint64_t tls_start_raw_data_va;
    uint64_t tls_end_raw_data_va;
    uint64_t tls_index_va;
    uint32_t tls_zero_fill_size;
    uint32_t tls_characteristics;
    int has_load_config;
    COMTRACE_PE_LOAD_CONFIG load_config;
    COMTRACE_PE_DEBUG_ENTRY *debug_entries;
    size_t debug_entry_count;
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

COMTRACE_PE_STATUS comtrace_pe_inspect_extra_data(
    const unsigned char *data,
    size_t size,
    COMTRACE_PE_IMAGE *image,
    const COMTRACE_PE_DATA_DIRECTORY *resource_directory,
    const COMTRACE_PE_DATA_DIRECTORY *tls_directory,
    const COMTRACE_PE_DATA_DIRECTORY *load_config_directory,
    const COMTRACE_PE_DATA_DIRECTORY *debug_directory
);

void comtrace_pe_image_destroy(COMTRACE_PE_IMAGE *image);

#endif
