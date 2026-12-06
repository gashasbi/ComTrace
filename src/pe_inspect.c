#include "pe_inspect.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

static int range_valid(size_t size, size_t offset, size_t length)
{
    return offset <= size && length <= size - offset;
}

static char *copy_ascii_string(const unsigned char *data, size_t size, size_t offset)
{
    size_t length = 0U;
    char *copy;
    if (offset > size) return NULL;
    while (length < 4096U && length < size - offset &&
        data[offset + length] != 0U) ++length;
    if (length == 4096U || length == size - offset) return NULL;
    copy = (char *)malloc(length + 1U);
    if (copy == NULL) return NULL;
    memcpy(copy, data + offset, length);
    copy[length] = '\0';
    return copy;
}

static int rva_to_offset(
    const COMTRACE_PE_IMAGE *image,
    uint32_t rva,
    size_t required,
    size_t file_size,
    size_t *offset)
{
    size_t index;
    if (rva < image->size_of_headers) {
        if (!range_valid(file_size, (size_t)rva, required)) return 0;
        *offset = (size_t)rva;
        return 1;
    }
    for (index = 0U; index < image->section_count_owned; ++index) {
        const COMTRACE_PE_SECTION *section = &image->sections[index];
        uint64_t span = section->virtual_size > section->raw_size ?
            section->virtual_size : section->raw_size;
        uint64_t delta;
        if ((uint64_t)rva < section->virtual_address ||
            (uint64_t)rva >= (uint64_t)section->virtual_address + span) continue;
        delta = (uint64_t)rva - section->virtual_address;
        if (delta > section->raw_size || required > section->raw_size - (size_t)delta)
            return 0;
        if (!range_valid(file_size, (size_t)section->raw_offset + (size_t)delta, required))
            return 0;
        *offset = (size_t)section->raw_offset + (size_t)delta;
        return 1;
    }
    return 0;
}

static COMTRACE_PE_STATUS append_import(
    COMTRACE_PE_IMAGE *image,
    const char *module_name,
    const char *symbol_name,
    uint16_t ordinal,
    int by_ordinal,
    int is_delay_import)
{
    COMTRACE_PE_IMPORT *next;
    size_t count = image->import_count;
    if (count >= SIZE_MAX / sizeof(*next)) return COMTRACE_PE_ALLOCATION_FAILED;
    next = (COMTRACE_PE_IMPORT *)realloc(image->imports, (count + 1U) * sizeof(*next));
    if (next == NULL) return COMTRACE_PE_ALLOCATION_FAILED;
    image->imports = next;
    memset(&image->imports[count], 0, sizeof(image->imports[count]));
    image->imports[count].module_name = (char *)malloc(strlen(module_name) + 1U);
    if (image->imports[count].module_name == NULL) return COMTRACE_PE_ALLOCATION_FAILED;
    strcpy_s(image->imports[count].module_name, strlen(module_name) + 1U, module_name);
    if (symbol_name != NULL) {
        image->imports[count].symbol_name = (char *)malloc(strlen(symbol_name) + 1U);
        if (image->imports[count].symbol_name == NULL) {
            free(image->imports[count].module_name);
            image->imports[count].module_name = NULL;
            return COMTRACE_PE_ALLOCATION_FAILED;
        }
        strcpy_s(image->imports[count].symbol_name, strlen(symbol_name) + 1U, symbol_name);
    }
    image->imports[count].ordinal = ordinal;
    image->imports[count].by_ordinal = by_ordinal;
    image->imports[count].is_delay_import = is_delay_import;
    image->import_count = count + 1U;
    return COMTRACE_PE_SUCCESS;
}

static COMTRACE_PE_STATUS parse_imports(
    const unsigned char *data,
    size_t size,
    COMTRACE_PE_IMAGE *image,
    uint32_t import_rva,
    uint32_t import_size)
{
    size_t descriptor_offset;
    size_t descriptor_count = import_size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
    size_t descriptor_index;
    if (import_rva == 0U && import_size == 0U) return COMTRACE_PE_SUCCESS;
    if (import_rva == 0U || import_size < sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
        import_size % sizeof(IMAGE_IMPORT_DESCRIPTOR) != 0U) return COMTRACE_PE_INVALID_IMAGE;
    if (!rva_to_offset(image, import_rva, sizeof(IMAGE_IMPORT_DESCRIPTOR), size, &descriptor_offset))
        return COMTRACE_PE_INVALID_IMAGE;

    for (descriptor_index = 0U; descriptor_index < descriptor_count; ++descriptor_index) {
        IMAGE_IMPORT_DESCRIPTOR descriptor;
        size_t current = descriptor_offset + descriptor_index * sizeof(descriptor);
        size_t name_offset;
        uint32_t thunk_rva;
        char *module_name;
        size_t thunk_index;
        if (!range_valid(size, current, sizeof(descriptor))) return COMTRACE_PE_INVALID_IMAGE;
        memcpy(&descriptor, data + current, sizeof(descriptor));
        if (descriptor.Name == 0U) return COMTRACE_PE_SUCCESS;
        if (!rva_to_offset(image, descriptor.Name, 1U, size, &name_offset))
            return COMTRACE_PE_INVALID_IMAGE;
        module_name = copy_ascii_string(data, size, name_offset);
        if (module_name == NULL) return COMTRACE_PE_INVALID_IMAGE;
        thunk_rva = descriptor.OriginalFirstThunk != 0U ?
            descriptor.OriginalFirstThunk : descriptor.FirstThunk;
        if (thunk_rva == 0U) {
            free(module_name);
            continue;
        }
        for (thunk_index = 0U; thunk_index < 65536U; ++thunk_index) {
            size_t thunk_offset;
            uint64_t thunk_value;
            int by_ordinal;
            uint16_t ordinal = 0U;
            char *symbol_name = NULL;
            size_t thunk_size = image->is_64_bit ? sizeof(uint64_t) : sizeof(uint32_t);
            uint64_t ordinal_flag = image->is_64_bit ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32;
            uint64_t thunk_rva_value = (uint64_t)thunk_rva + (uint64_t)thunk_index * thunk_size;
            if (thunk_rva_value > UINT32_MAX ||
                !rva_to_offset(image, (uint32_t)thunk_rva_value, thunk_size, size, &thunk_offset)) {
                free(module_name);
                return COMTRACE_PE_INVALID_IMAGE;
            }
            thunk_value = 0ULL;
            if (image->is_64_bit) memcpy(&thunk_value, data + thunk_offset, sizeof(uint64_t));
            else {
                uint32_t value32;
                memcpy(&value32, data + thunk_offset, sizeof(value32));
                thunk_value = value32;
            }
            if (thunk_value == 0ULL) break;
            by_ordinal = (thunk_value & ordinal_flag) != 0ULL;
            if (by_ordinal) ordinal = (uint16_t)(thunk_value & 0xffffU);
            else {
                size_t import_name_offset;
                if (thunk_value > UINT32_MAX ||
                    !rva_to_offset(image, (uint32_t)thunk_value, sizeof(uint16_t) + 1U,
                        size, &import_name_offset)) {
                    free(module_name);
                    return COMTRACE_PE_INVALID_IMAGE;
                }
                symbol_name = copy_ascii_string(data, size, import_name_offset + sizeof(uint16_t));
                if (symbol_name == NULL) {
                    free(module_name);
                    return COMTRACE_PE_INVALID_IMAGE;
                }
            }
            {
                COMTRACE_PE_STATUS status = append_import(image, module_name, symbol_name, ordinal, by_ordinal, 0);
                free(symbol_name);
                if (status != COMTRACE_PE_SUCCESS) {
                    free(module_name);
                    return status;
                }
            }
        }
        free(module_name);
        if (thunk_index == 65536U) return COMTRACE_PE_INVALID_IMAGE;
    }
    return COMTRACE_PE_INVALID_IMAGE;
}


typedef struct {
    uint32_t attributes;
    uint32_t name;
    uint32_t module_handle;
    uint32_t import_address_table;
    uint32_t import_name_table;
    uint32_t bound_import_address_table;
    uint32_t unload_import_address_table;
    uint32_t timestamp;
} COMTRACE_PE_DELAY_IMPORT_DESCRIPTOR;

static int delay_address_to_rva(
    uint64_t value,
    int rva_based,
    uint64_t image_base,
    uint32_t *rva)
{
    uint64_t converted;
    if (value == 0ULL) {
        *rva = 0U;
        return 1;
    }
    if (rva_based) converted = value;
    else {
        if (value < image_base) return 0;
        converted = value - image_base;
    }
    if (converted > UINT32_MAX) return 0;
    *rva = (uint32_t)converted;
    return 1;
}


static COMTRACE_PE_STATUS append_export(
    COMTRACE_PE_IMAGE *image,
    const char *name,
    const char *forwarder,
    uint32_t ordinal,
    uint32_t function_rva)
{
    COMTRACE_PE_EXPORT *next;
    size_t count = image->export_count;
    if (count >= SIZE_MAX / sizeof(*next)) return COMTRACE_PE_ALLOCATION_FAILED;
    next = (COMTRACE_PE_EXPORT *)realloc(image->exports, (count + 1U) * sizeof(*next));
    if (next == NULL) return COMTRACE_PE_ALLOCATION_FAILED;
    image->exports = next;
    memset(&image->exports[count], 0, sizeof(image->exports[count]));
    if (name != NULL) {
        image->exports[count].name = (char *)malloc(strlen(name) + 1U);
        if (image->exports[count].name == NULL) return COMTRACE_PE_ALLOCATION_FAILED;
        strcpy_s(image->exports[count].name, strlen(name) + 1U, name);
    }
    if (forwarder != NULL) {
        image->exports[count].forwarder = (char *)malloc(strlen(forwarder) + 1U);
        if (image->exports[count].forwarder == NULL) {
            free(image->exports[count].name);
            image->exports[count].name = NULL;
            return COMTRACE_PE_ALLOCATION_FAILED;
        }
        strcpy_s(image->exports[count].forwarder, strlen(forwarder) + 1U, forwarder);
    }
    image->exports[count].ordinal = ordinal;
    image->exports[count].function_rva = function_rva;
    image->export_count = count + 1U;
    return COMTRACE_PE_SUCCESS;
}

static COMTRACE_PE_STATUS read_export_forwarder(
    const unsigned char *data,
    size_t size,
    const COMTRACE_PE_IMAGE *image,
    uint32_t export_rva,
    uint32_t export_size,
    uint32_t function_rva,
    char **forwarder)
{
    size_t offset;
    uint64_t directory_end = (uint64_t)export_rva + export_size;
    *forwarder = NULL;
    if (function_rva >= image->size_of_image) return COMTRACE_PE_INVALID_IMAGE;
    if ((uint64_t)function_rva < export_rva || (uint64_t)function_rva >= directory_end)
        return COMTRACE_PE_SUCCESS;
    if (!rva_to_offset(image, function_rva, 1U, size, &offset))
        return COMTRACE_PE_INVALID_IMAGE;
    *forwarder = copy_ascii_string(data, size, offset);
    return *forwarder == NULL ? COMTRACE_PE_INVALID_IMAGE : COMTRACE_PE_SUCCESS;
}

static COMTRACE_PE_STATUS parse_exports(
    const unsigned char *data,
    size_t size,
    COMTRACE_PE_IMAGE *image,
    uint32_t directory_rva,
    uint32_t directory_size)
{
    IMAGE_EXPORT_DIRECTORY directory;
    size_t directory_offset;
    size_t functions_offset = 0U, names_offset = 0U, ordinals_offset = 0U;
    unsigned char *named_functions = NULL;
    size_t index;
    COMTRACE_PE_STATUS status = COMTRACE_PE_SUCCESS;

    if (directory_rva == 0U && directory_size == 0U) return COMTRACE_PE_SUCCESS;
    if (directory_rva == 0U || directory_size < sizeof(directory) ||
        !rva_to_offset(image, directory_rva, sizeof(directory), size, &directory_offset))
        return COMTRACE_PE_INVALID_IMAGE;
    memcpy(&directory, data + directory_offset, sizeof(directory));
    if (directory.NumberOfFunctions > 65536U || directory.NumberOfNames > 65536U ||
        (directory.NumberOfFunctions != 0U && directory.AddressOfFunctions == 0U) ||
        (directory.NumberOfNames != 0U &&
         (directory.AddressOfNames == 0U || directory.AddressOfNameOrdinals == 0U)))
        return COMTRACE_PE_INVALID_IMAGE;
    if (directory.NumberOfFunctions != 0U) {
        size_t bytes = (size_t)directory.NumberOfFunctions * sizeof(uint32_t);
        if (!rva_to_offset(image, directory.AddressOfFunctions, bytes, size, &functions_offset))
            return COMTRACE_PE_INVALID_IMAGE;
        named_functions = (unsigned char *)calloc(directory.NumberOfFunctions, 1U);
        if (named_functions == NULL) return COMTRACE_PE_ALLOCATION_FAILED;
    }
    if (directory.NumberOfNames != 0U) {
        size_t name_bytes = (size_t)directory.NumberOfNames * sizeof(uint32_t);
        size_t ordinal_bytes = (size_t)directory.NumberOfNames * sizeof(uint16_t);
        if (!rva_to_offset(image, directory.AddressOfNames, name_bytes, size, &names_offset) ||
            !rva_to_offset(image, directory.AddressOfNameOrdinals, ordinal_bytes, size, &ordinals_offset)) {
            free(named_functions);
            return COMTRACE_PE_INVALID_IMAGE;
        }
    }

    for (index = 0U; index < directory.NumberOfNames; ++index) {
        uint32_t name_rva, function_rva;
        uint16_t ordinal_index;
        size_t name_offset;
        char *name;
        char *forwarder = NULL;
        uint64_t ordinal_value;
        memcpy(&name_rva, data + names_offset + index * sizeof(name_rva), sizeof(name_rva));
        memcpy(&ordinal_index, data + ordinals_offset + index * sizeof(ordinal_index), sizeof(ordinal_index));
        if (ordinal_index >= directory.NumberOfFunctions ||
            !rva_to_offset(image, name_rva, 1U, size, &name_offset)) {
            status = COMTRACE_PE_INVALID_IMAGE;
            goto cleanup;
        }
        memcpy(&function_rva,
            data + functions_offset + (size_t)ordinal_index * sizeof(function_rva),
            sizeof(function_rva));
        if (function_rva == 0U) {
            status = COMTRACE_PE_INVALID_IMAGE;
            goto cleanup;
        }
        name = copy_ascii_string(data, size, name_offset);
        if (name == NULL) {
            status = COMTRACE_PE_INVALID_IMAGE;
            goto cleanup;
        }
        status = read_export_forwarder(data, size, image, directory_rva,
            directory_size, function_rva, &forwarder);
        if (status == COMTRACE_PE_SUCCESS) {
            ordinal_value = (uint64_t)directory.Base + ordinal_index;
            if (ordinal_value > UINT32_MAX) status = COMTRACE_PE_INVALID_IMAGE;
            else status = append_export(image, name, forwarder,
                (uint32_t)ordinal_value, function_rva);
        }
        free(name);
        free(forwarder);
        if (status != COMTRACE_PE_SUCCESS) goto cleanup;
        named_functions[ordinal_index] = 1U;
    }

    for (index = 0U; index < directory.NumberOfFunctions; ++index) {
        uint32_t function_rva;
        uint64_t ordinal_value;
        char *forwarder = NULL;
        if (named_functions[index]) continue;
        memcpy(&function_rva,
            data + functions_offset + index * sizeof(function_rva), sizeof(function_rva));
        if (function_rva == 0U) continue;
        ordinal_value = (uint64_t)directory.Base + index;
        if (ordinal_value > UINT32_MAX) {
            status = COMTRACE_PE_INVALID_IMAGE;
            goto cleanup;
        }
        status = read_export_forwarder(data, size, image, directory_rva,
            directory_size, function_rva, &forwarder);
        if (status == COMTRACE_PE_SUCCESS)
            status = append_export(image, NULL, forwarder, (uint32_t)ordinal_value, function_rva);
        free(forwarder);
        if (status != COMTRACE_PE_SUCCESS) goto cleanup;
    }

cleanup:
    free(named_functions);
    return status;
}

static COMTRACE_PE_STATUS parse_delay_imports(
    const unsigned char *data,
    size_t size,
    COMTRACE_PE_IMAGE *image,
    uint32_t directory_rva,
    uint32_t directory_size)
{
    size_t descriptor_offset;
    size_t descriptor_count;
    size_t descriptor_index;
    if (directory_rva == 0U && directory_size == 0U) return COMTRACE_PE_SUCCESS;
    if (directory_rva == 0U ||
        directory_size < sizeof(COMTRACE_PE_DELAY_IMPORT_DESCRIPTOR) ||
        directory_size % sizeof(COMTRACE_PE_DELAY_IMPORT_DESCRIPTOR) != 0U)
        return COMTRACE_PE_INVALID_IMAGE;
    if (!rva_to_offset(image, directory_rva,
        sizeof(COMTRACE_PE_DELAY_IMPORT_DESCRIPTOR), size, &descriptor_offset))
        return COMTRACE_PE_INVALID_IMAGE;
    descriptor_count = directory_size / sizeof(COMTRACE_PE_DELAY_IMPORT_DESCRIPTOR);

    for (descriptor_index = 0U; descriptor_index < descriptor_count; ++descriptor_index) {
        COMTRACE_PE_DELAY_IMPORT_DESCRIPTOR descriptor;
        size_t current = descriptor_offset + descriptor_index * sizeof(descriptor);
        size_t name_offset;
        uint32_t name_rva, thunk_rva;
        int rva_based;
        char *module_name;
        size_t thunk_index;
        if (!range_valid(size, current, sizeof(descriptor))) return COMTRACE_PE_INVALID_IMAGE;
        memcpy(&descriptor, data + current, sizeof(descriptor));
        if (descriptor.attributes == 0U && descriptor.name == 0U &&
            descriptor.module_handle == 0U && descriptor.import_address_table == 0U &&
            descriptor.import_name_table == 0U && descriptor.bound_import_address_table == 0U &&
            descriptor.unload_import_address_table == 0U && descriptor.timestamp == 0U)
            return COMTRACE_PE_SUCCESS;
        rva_based = (descriptor.attributes & 1U) != 0U;
        if (!delay_address_to_rva(descriptor.name, rva_based, image->image_base, &name_rva) ||
            !delay_address_to_rva(
                descriptor.import_name_table != 0U ?
                    descriptor.import_name_table : descriptor.import_address_table,
                rva_based, image->image_base, &thunk_rva) ||
            name_rva == 0U || thunk_rva == 0U ||
            !rva_to_offset(image, name_rva, 1U, size, &name_offset))
            return COMTRACE_PE_INVALID_IMAGE;
        module_name = copy_ascii_string(data, size, name_offset);
        if (module_name == NULL) return COMTRACE_PE_INVALID_IMAGE;

        for (thunk_index = 0U; thunk_index < 65536U; ++thunk_index) {
            size_t thunk_offset;
            uint64_t thunk_value = 0ULL;
            uint64_t ordinal_flag = image->is_64_bit ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32;
            size_t thunk_size = image->is_64_bit ? sizeof(uint64_t) : sizeof(uint32_t);
            uint64_t thunk_entry_rva = (uint64_t)thunk_rva + (uint64_t)thunk_index * thunk_size;
            int by_ordinal;
            uint16_t ordinal = 0U;
            char *symbol_name = NULL;
            if (thunk_entry_rva > UINT32_MAX ||
                !rva_to_offset(image, (uint32_t)thunk_entry_rva, thunk_size, size, &thunk_offset)) {
                free(module_name);
                return COMTRACE_PE_INVALID_IMAGE;
            }
            if (image->is_64_bit) memcpy(&thunk_value, data + thunk_offset, sizeof(uint64_t));
            else {
                uint32_t value32;
                memcpy(&value32, data + thunk_offset, sizeof(value32));
                thunk_value = value32;
            }
            if (thunk_value == 0ULL) break;
            by_ordinal = (thunk_value & ordinal_flag) != 0ULL;
            if (by_ordinal) ordinal = (uint16_t)(thunk_value & 0xffffU);
            else {
                uint32_t import_name_rva;
                size_t import_name_offset;
                if (!delay_address_to_rva(thunk_value, rva_based, image->image_base, &import_name_rva) ||
                    !rva_to_offset(image, import_name_rva, sizeof(uint16_t) + 1U,
                        size, &import_name_offset)) {
                    free(module_name);
                    return COMTRACE_PE_INVALID_IMAGE;
                }
                symbol_name = copy_ascii_string(data, size, import_name_offset + sizeof(uint16_t));
                if (symbol_name == NULL) {
                    free(module_name);
                    return COMTRACE_PE_INVALID_IMAGE;
                }
            }
            {
                COMTRACE_PE_STATUS status = append_import(
                    image, module_name, symbol_name, ordinal, by_ordinal, 1);
                free(symbol_name);
                if (status != COMTRACE_PE_SUCCESS) {
                    free(module_name);
                    return status;
                }
            }
        }
        free(module_name);
        if (thunk_index == 65536U) return COMTRACE_PE_INVALID_IMAGE;
    }
    return COMTRACE_PE_INVALID_IMAGE;
}

void comtrace_pe_image_destroy(COMTRACE_PE_IMAGE *image)
{
    size_t index;
    if (image == NULL) return;
    free(image->sections);
    for (index = 0U; index < image->import_count; ++index) {
        free(image->imports[index].module_name);
        free(image->imports[index].symbol_name);
    }
    free(image->imports);
    for (index = 0U; index < image->export_count; ++index) {
        free(image->exports[index].name);
        free(image->exports[index].forwarder);
    }
    free(image->exports);
    for (index = 0U; index < image->resource_count; ++index) {
        free(image->resources[index].type_name);
        free(image->resources[index].name);
        free(image->resources[index].language_name);
        free(image->resources[index].manifest_text);
    }
    free(image->resources);
    free(image->tls_callbacks);
    for (index = 0U; index < image->debug_entry_count; ++index)
        free(image->debug_entries[index].pdb_path);
    free(image->debug_entries);
    memset(image, 0, sizeof(*image));
}

COMTRACE_PE_STATUS comtrace_pe_inspect_buffer(
    const void *buffer,
    size_t size,
    COMTRACE_PE_IMAGE *image)
{
    const unsigned char *data = (const unsigned char *)buffer;
    IMAGE_DOS_HEADER dos;
    IMAGE_FILE_HEADER file_header;
    DWORD signature;
    size_t nt_offset;
    size_t file_header_offset;
    size_t optional_offset;
    size_t section_offset;
    size_t section_bytes;
    uint32_t import_rva = 0U, import_size = 0U;
    uint32_t delay_import_rva = 0U, delay_import_size = 0U;
    uint32_t export_rva = 0U, export_size = 0U;
    COMTRACE_PE_DATA_DIRECTORY resource_directory = { 0U, 0U };
    COMTRACE_PE_DATA_DIRECTORY tls_directory = { 0U, 0U };
    COMTRACE_PE_DATA_DIRECTORY load_config_directory = { 0U, 0U };
    COMTRACE_PE_DATA_DIRECTORY debug_directory = { 0U, 0U };
    size_t index;
    COMTRACE_PE_STATUS status;

    if (image == NULL) return COMTRACE_PE_INVALID_ARGUMENT;
    memset(image, 0, sizeof(*image));
    if (buffer == NULL || size < sizeof(dos)) return COMTRACE_PE_INVALID_ARGUMENT;
    memcpy(&dos, data, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0)
        return COMTRACE_PE_INVALID_IMAGE;
    nt_offset = (size_t)dos.e_lfanew;
    if (!range_valid(size, nt_offset, sizeof(signature) + sizeof(file_header)))
        return COMTRACE_PE_INVALID_IMAGE;
    memcpy(&signature, data + nt_offset, sizeof(signature));
    if (signature != IMAGE_NT_SIGNATURE) return COMTRACE_PE_INVALID_IMAGE;
    file_header_offset = nt_offset + sizeof(signature);
    memcpy(&file_header, data + file_header_offset, sizeof(file_header));
    if (file_header.NumberOfSections == 0U || file_header.NumberOfSections > 96U)
        return COMTRACE_PE_INVALID_IMAGE;
    optional_offset = file_header_offset + sizeof(file_header);
    if (!range_valid(size, optional_offset, file_header.SizeOfOptionalHeader))
        return COMTRACE_PE_INVALID_IMAGE;

    image->machine = file_header.Machine;
    image->characteristics = file_header.Characteristics;
    image->section_count = file_header.NumberOfSections;
    image->timestamp = file_header.TimeDateStamp;

    {
        WORD magic;
        if (file_header.SizeOfOptionalHeader < sizeof(magic)) return COMTRACE_PE_INVALID_IMAGE;
        memcpy(&magic, data + optional_offset, sizeof(magic));
        if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            IMAGE_OPTIONAL_HEADER32 optional;
            if (file_header.SizeOfOptionalHeader < sizeof(optional)) return COMTRACE_PE_INVALID_IMAGE;
            memcpy(&optional, data + optional_offset, sizeof(optional));
            image->is_64_bit = 0;
            image->image_base = optional.ImageBase;
            image->entry_point_rva = optional.AddressOfEntryPoint;
            image->size_of_image = optional.SizeOfImage;
            image->size_of_headers = optional.SizeOfHeaders;
            image->checksum = optional.CheckSum;
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT)
            {
                import_rva = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
                import_size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
            }
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
                export_rva = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
                export_size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
            }

            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) {
                delay_import_rva = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress;
                delay_import_size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size;
            }

            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_RESOURCE) {
                resource_directory.virtual_address = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
                resource_directory.size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size;
            }
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS) {
                tls_directory.virtual_address = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
                tls_directory.size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size;
            }
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
                load_config_directory.virtual_address = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
                load_config_directory.size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
            }
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG) {
                debug_directory.virtual_address = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress;
                debug_directory.size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
            }
            strcpy_s(image->architecture, sizeof(image->architecture),
                file_header.Machine == IMAGE_FILE_MACHINE_I386 ? "x86" : "unknown");
        } else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            IMAGE_OPTIONAL_HEADER64 optional;
            if (file_header.SizeOfOptionalHeader < sizeof(optional)) return COMTRACE_PE_INVALID_IMAGE;
            memcpy(&optional, data + optional_offset, sizeof(optional));
            image->is_64_bit = 1;
            image->image_base = optional.ImageBase;
            image->entry_point_rva = optional.AddressOfEntryPoint;
            image->size_of_image = optional.SizeOfImage;
            image->size_of_headers = optional.SizeOfHeaders;
            image->checksum = optional.CheckSum;
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT)
            {
                import_rva = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
                import_size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
            }
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
                export_rva = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
                export_size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
            }
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) {
                delay_import_rva = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress;
                delay_import_size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size;
            }

            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_RESOURCE) {
                resource_directory.virtual_address = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
                resource_directory.size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size;
            }
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS) {
                tls_directory.virtual_address = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
                tls_directory.size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size;
            }
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
                load_config_directory.virtual_address = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
                load_config_directory.size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
            }
            if (optional.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG) {
                debug_directory.virtual_address = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress;
                debug_directory.size = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
            }
            strcpy_s(image->architecture, sizeof(image->architecture),
                file_header.Machine == IMAGE_FILE_MACHINE_AMD64 ? "x64" :
                (file_header.Machine == IMAGE_FILE_MACHINE_ARM64 ? "arm64" : "unknown"));
        } else return COMTRACE_PE_UNSUPPORTED_IMAGE;
    }

    section_offset = optional_offset + file_header.SizeOfOptionalHeader;
    section_bytes = (size_t)file_header.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (!range_valid(size, section_offset, section_bytes)) return COMTRACE_PE_INVALID_IMAGE;
    image->sections = (COMTRACE_PE_SECTION *)calloc(file_header.NumberOfSections, sizeof(*image->sections));
    if (image->sections == NULL) return COMTRACE_PE_ALLOCATION_FAILED;
    image->section_count_owned = file_header.NumberOfSections;

    for (index = 0U; index < file_header.NumberOfSections; ++index) {
        IMAGE_SECTION_HEADER section;
        size_t offset = section_offset + index * sizeof(section);
        memcpy(&section, data + offset, sizeof(section));
        memcpy(image->sections[index].name, section.Name, IMAGE_SIZEOF_SHORT_NAME);
        image->sections[index].name[IMAGE_SIZEOF_SHORT_NAME] = '\0';
        image->sections[index].virtual_address = section.VirtualAddress;
        image->sections[index].virtual_size = section.Misc.VirtualSize;
        image->sections[index].raw_offset = section.PointerToRawData;
        image->sections[index].raw_size = section.SizeOfRawData;
        image->sections[index].characteristics = section.Characteristics;
        if (section.SizeOfRawData != 0U &&
            !range_valid(size, section.PointerToRawData, section.SizeOfRawData)) {
            comtrace_pe_image_destroy(image);
            return COMTRACE_PE_INVALID_IMAGE;
        }
    }

    status = parse_imports(data, size, image, import_rva, import_size);
    if (status == COMTRACE_PE_SUCCESS)
        status = parse_delay_imports(data, size, image, delay_import_rva, delay_import_size);
    if (status == COMTRACE_PE_SUCCESS)
        status = parse_exports(data, size, image, export_rva, export_size);
    if (status == COMTRACE_PE_SUCCESS)
        status = comtrace_pe_inspect_extra_data(data, size, image,
            &resource_directory, &tls_directory, &load_config_directory, &debug_directory);
    if (status != COMTRACE_PE_SUCCESS) {
        comtrace_pe_image_destroy(image);
        return status;
    }
    return COMTRACE_PE_SUCCESS;
}

COMTRACE_PE_STATUS comtrace_pe_inspect_file(
    const wchar_t *path,
    COMTRACE_PE_IMAGE *image)
{
    HANDLE file;
    LARGE_INTEGER file_size;
    unsigned char *buffer;
    size_t offset = 0U;
    COMTRACE_PE_STATUS status;
    if (path == NULL || image == NULL) return COMTRACE_PE_INVALID_ARGUMENT;
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return COMTRACE_PE_IO_ERROR;
    if (!GetFileSizeEx(file, &file_size) || file_size.QuadPart <= 0 ||
        (ULONGLONG)file_size.QuadPart > (ULONGLONG)SIZE_MAX) {
        CloseHandle(file);
        return COMTRACE_PE_IO_ERROR;
    }
    buffer = (unsigned char *)malloc((size_t)file_size.QuadPart);
    if (buffer == NULL) {
        CloseHandle(file);
        return COMTRACE_PE_ALLOCATION_FAILED;
    }
    while (offset < (size_t)file_size.QuadPart) {
        DWORD request = (DWORD)(((size_t)file_size.QuadPart - offset) > MAXDWORD ?
            MAXDWORD : ((size_t)file_size.QuadPart - offset));
        DWORD read_count = 0U;
        if (!ReadFile(file, buffer + offset, request, &read_count, NULL) || read_count == 0U) {
            free(buffer);
            CloseHandle(file);
            return COMTRACE_PE_IO_ERROR;
        }
        offset += read_count;
    }
    CloseHandle(file);
    status = comtrace_pe_inspect_buffer(buffer, (size_t)file_size.QuadPart, image);
    free(buffer);
    return status;
}
