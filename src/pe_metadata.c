#include "pe_inspect.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PE_RESOURCE_ENTRY_LIMIT 4096U
#define PE_RESOURCE_DEPTH_LIMIT 3U
#define PE_TLS_CALLBACK_LIMIT 256U
#define PE_MANIFEST_LIMIT (1024U * 1024U)
#define PE_DEBUG_ENTRY_LIMIT 4096U

typedef struct {
    const unsigned char *data;
    size_t size;
    COMTRACE_PE_IMAGE *image;
    size_t root_offset;
    uint32_t root_size;
    size_t entry_count;
    uint32_t stack[PE_RESOURCE_DEPTH_LIMIT];
    char *path[PE_RESOURCE_DEPTH_LIMIT];
} PE_RESOURCE_CONTEXT;

static int pe_range_valid(size_t size, size_t offset, size_t length)
{
    return offset <= size && length <= size - offset;
}

static int pe_map_rva(
    const COMTRACE_PE_IMAGE *image,
    uint32_t rva,
    size_t required,
    size_t file_size,
    size_t *offset)
{
    size_t index;
    if (rva < image->size_of_headers) {
        if (!pe_range_valid(file_size, (size_t)rva, required)) return 0;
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
        if (!pe_range_valid(file_size, (size_t)section->raw_offset + (size_t)delta, required))
            return 0;
        *offset = (size_t)section->raw_offset + (size_t)delta;
        return 1;
    }
    return 0;
}

static char *pe_duplicate_string(const char *value)
{
    size_t length;
    char *copy;
    if (value == NULL) return NULL;
    length = strlen(value);
    if (length == SIZE_MAX) return NULL;
    copy = (char *)malloc(length + 1U);
    if (copy != NULL) memcpy(copy, value, length + 1U);
    return copy;
}

static int append_utf8(unsigned char *output, size_t capacity, size_t *used, uint32_t codepoint)
{
    unsigned char encoded[4];
    size_t count;
    if (codepoint == 0U || codepoint > 0x10ffffU ||
        (codepoint >= 0xd800U && codepoint <= 0xdfffU)) return 0;
    if (codepoint <= 0x7fU) {
        encoded[0] = (unsigned char)codepoint;
        count = 1U;
    } else if (codepoint <= 0x7ffU) {
        encoded[0] = (unsigned char)(0xc0U | (codepoint >> 6));
        encoded[1] = (unsigned char)(0x80U | (codepoint & 0x3fU));
        count = 2U;
    } else if (codepoint <= 0xffffU) {
        encoded[0] = (unsigned char)(0xe0U | (codepoint >> 12));
        encoded[1] = (unsigned char)(0x80U | ((codepoint >> 6) & 0x3fU));
        encoded[2] = (unsigned char)(0x80U | (codepoint & 0x3fU));
        count = 3U;
    } else {
        encoded[0] = (unsigned char)(0xf0U | (codepoint >> 18));
        encoded[1] = (unsigned char)(0x80U | ((codepoint >> 12) & 0x3fU));
        encoded[2] = (unsigned char)(0x80U | ((codepoint >> 6) & 0x3fU));
        encoded[3] = (unsigned char)(0x80U | (codepoint & 0x3fU));
        count = 4U;
    }
    if (*used > capacity || count > capacity - *used) return 0;
    memcpy(output + *used, encoded, count);
    *used += count;
    return 1;
}

static char *resource_utf16_string(const unsigned char *data, size_t size, size_t offset)
{
    uint16_t character_count;
    size_t byte_count, index, used = 0U;
    unsigned char *output;
    if (!pe_range_valid(size, offset, sizeof(character_count))) return NULL;
    memcpy(&character_count, data + offset, sizeof(character_count));
    if (character_count > 1024U) return NULL;
    byte_count = (size_t)character_count * sizeof(uint16_t);
    if (!pe_range_valid(size, offset + sizeof(character_count), byte_count)) return NULL;
    output = (unsigned char *)malloc(byte_count * 2U + 1U);
    if (output == NULL) return NULL;
    for (index = 0U; index < character_count; ++index) {
        uint16_t first;
        uint32_t codepoint;
        memcpy(&first, data + offset + sizeof(character_count) + index * 2U, sizeof(first));
        codepoint = first;
        if (first >= 0xd800U && first <= 0xdbffU) {
            uint16_t second;
            if (index + 1U >= character_count) {
                free(output);
                return NULL;
            }
            memcpy(&second, data + offset + sizeof(character_count) + (index + 1U) * 2U, sizeof(second));
            if (second < 0xdc00U || second > 0xdfffU) {
                free(output);
                return NULL;
            }
            codepoint = 0x10000U + (((uint32_t)first - 0xd800U) << 10) +
                ((uint32_t)second - 0xdc00U);
            ++index;
        }
        if (!append_utf8(output, byte_count * 2U, &used, codepoint)) {
            free(output);
            return NULL;
        }
    }
    output[used] = 0U;
    return (char *)output;
}

static int valid_utf8(const unsigned char *data, size_t size)
{
    size_t index = 0U;
    while (index < size) {
        uint32_t codepoint;
        unsigned char first = data[index++];
        size_t continuation, item;
        if (first == 0U) return 0;
        if (first <= 0x7fU) continue;
        if ((first & 0xe0U) == 0xc0U) {
            codepoint = first & 0x1fU;
            continuation = 1U;
            if (codepoint < 2U) return 0;
        } else if ((first & 0xf0U) == 0xe0U) {
            codepoint = first & 0x0fU;
            continuation = 2U;
        } else if ((first & 0xf8U) == 0xf0U) {
            codepoint = first & 0x07U;
            continuation = 3U;
        } else return 0;
        if (continuation > size - index) return 0;
        for (item = 0U; item < continuation; ++item) {
            unsigned char next = data[index++];
            if ((next & 0xc0U) != 0x80U) return 0;
            codepoint = (codepoint << 6) | (next & 0x3fU);
        }
        if ((continuation == 2U && codepoint < 0x800U) ||
            (continuation == 3U && codepoint < 0x10000U) ||
            codepoint > 0x10ffffU ||
            (codepoint >= 0xd800U && codepoint <= 0xdfffU)) return 0;
    }
    return 1;
}

static char *copy_manifest_text(const unsigned char *data, size_t size)
{
    unsigned char *output;
    size_t index, used = 0U;
    if (size == 0U || size > PE_MANIFEST_LIMIT) return NULL;
    if (size >= 2U && data[0] == 0xffU && data[1] == 0xfeU) {
        if ((size - 2U) % 2U != 0U) return NULL;
        output = (unsigned char *)malloc((size - 2U) * 2U + 1U);
        if (output == NULL) return NULL;
        for (index = 2U; index < size; index += 2U) {
            uint16_t first = (uint16_t)(data[index] | ((uint16_t)data[index + 1U] << 8));
            uint32_t codepoint = first;
            if (first >= 0xd800U && first <= 0xdbffU) {
                uint16_t second;
                if (index + 3U >= size) {
                    free(output);
                    return NULL;
                }
                second = (uint16_t)(data[index + 2U] | ((uint16_t)data[index + 3U] << 8));
                if (second < 0xdc00U || second > 0xdfffU) {
                    free(output);
                    return NULL;
                }
                codepoint = 0x10000U + (((uint32_t)first - 0xd800U) << 10) +
                    ((uint32_t)second - 0xdc00U);
                index += 2U;
            }
            if (!append_utf8(output, (size - 2U) * 2U, &used, codepoint)) {
                free(output);
                return NULL;
            }
        }
        output[used] = 0U;
        return (char *)output;
    }
    if (size >= 2U && data[0] == 0xfeU && data[1] == 0xffU) return NULL;
    if (size >= 3U && data[0] == 0xefU && data[1] == 0xbbU && data[2] == 0xbfU) {
        data += 3U;
        size -= 3U;
    }
    if (!valid_utf8(data, size)) return NULL;
    output = (unsigned char *)malloc(size + 1U);
    if (output == NULL) return NULL;
    memcpy(output, data, size);
    output[size] = 0U;
    return (char *)output;
}

static char *resource_entry_label(
    const unsigned char *data,
    size_t size,
    size_t root_offset,
    uint32_t encoded,
    uint32_t *numeric_id,
    int *is_numeric)
{
    char label[32];
    int written;
    if ((encoded & 0x80000000U) == 0U) {
        *numeric_id = encoded;
        *is_numeric = 1;
        written = snprintf(label, sizeof(label), "#%u", encoded);
        if (written < 0 || (size_t)written >= sizeof(label)) return NULL;
        return pe_duplicate_string(label);
    }
    *numeric_id = 0U;
    *is_numeric = 0;
    if ((size_t)(encoded & 0x7fffffffU) > SIZE_MAX - root_offset) return NULL;
    return resource_utf16_string(data, size, root_offset + (size_t)(encoded & 0x7fffffffU));
}

static COMTRACE_PE_STATUS append_resource(
    PE_RESOURCE_CONTEXT *context,
    const char *type_name,
    const char *name,
    const char *language,
    uint32_t language_id,
    int has_language_id,
    uint32_t data_rva,
    uint32_t data_size,
    uint32_t code_page,
    size_t data_offset)
{
    COMTRACE_PE_RESOURCE *next;
    COMTRACE_PE_RESOURCE *item;
    size_t count = context->image->resource_count;
    if (count >= PE_RESOURCE_ENTRY_LIMIT ||
        count >= SIZE_MAX / sizeof(*next)) return COMTRACE_PE_INVALID_IMAGE;
    next = (COMTRACE_PE_RESOURCE *)realloc(
        context->image->resources, (count + 1U) * sizeof(*next));
    if (next == NULL) return COMTRACE_PE_ALLOCATION_FAILED;
    context->image->resources = next;
    item = &next[count];
    memset(item, 0, sizeof(*item));
    item->type_name = pe_duplicate_string(type_name != NULL ? type_name : "unknown");
    item->name = pe_duplicate_string(name != NULL ? name : "unknown");
    item->language_name = pe_duplicate_string(language != NULL ? language : "unknown");
    if (item->type_name == NULL || item->name == NULL || item->language_name == NULL) {
        free(item->type_name);
        free(item->name);
        free(item->language_name);
        memset(item, 0, sizeof(*item));
        return COMTRACE_PE_ALLOCATION_FAILED;
    }
    item->language_id = language_id;
    item->has_language_id = has_language_id;
    item->data_rva = data_rva;
    item->data_size = data_size;
    item->code_page = code_page;
    item->is_manifest = strcmp(item->type_name, "#24") == 0 ||
        strcmp(item->type_name, "MANIFEST") == 0;
    if (item->is_manifest && data_size <= PE_MANIFEST_LIMIT && data_size != 0U)
        item->manifest_text = copy_manifest_text(context->data + data_offset, data_size);
    context->image->resource_count = count + 1U;
    return COMTRACE_PE_SUCCESS;
}

static COMTRACE_PE_STATUS parse_resource_table(
    PE_RESOURCE_CONTEXT *context,
    uint32_t relative_offset,
    unsigned int depth)
{
    uint16_t named_count, id_count;
    size_t table_offset, entry_count, index;
    unsigned int ancestor;
    if (depth >= PE_RESOURCE_DEPTH_LIMIT ||
        relative_offset > context->root_size ||
        context->root_size - relative_offset < 16U) return COMTRACE_PE_INVALID_IMAGE;
    for (ancestor = 0U; ancestor < depth; ++ancestor)
        if (context->stack[ancestor] == relative_offset) return COMTRACE_PE_INVALID_IMAGE;
    if ((size_t)relative_offset > SIZE_MAX - context->root_offset) return COMTRACE_PE_INVALID_IMAGE;
    table_offset = context->root_offset + relative_offset;
    if (!pe_range_valid(context->size, table_offset, 16U)) return COMTRACE_PE_INVALID_IMAGE;
    memcpy(&named_count, context->data + table_offset + 12U, sizeof(named_count));
    memcpy(&id_count, context->data + table_offset + 14U, sizeof(id_count));
    entry_count = (size_t)named_count + id_count;
    if (entry_count > PE_RESOURCE_ENTRY_LIMIT - context->entry_count ||
        entry_count > (context->root_size - relative_offset - 16U) / 8U ||
        !pe_range_valid(context->size, table_offset + 16U, entry_count * 8U))
        return COMTRACE_PE_INVALID_IMAGE;
    context->entry_count += entry_count;
    context->stack[depth] = relative_offset;

    for (index = 0U; index < entry_count; ++index) {
        uint32_t encoded_name, encoded_target, numeric_id = 0U;
        int is_numeric = 0;
        char *label;
        size_t entry_offset = table_offset + 16U + index * 8U;
        memcpy(&encoded_name, context->data + entry_offset, sizeof(encoded_name));
        memcpy(&encoded_target, context->data + entry_offset + 4U, sizeof(encoded_target));
        label = resource_entry_label(context->data, context->size, context->root_offset,
            encoded_name, &numeric_id, &is_numeric);
        if (label == NULL) return COMTRACE_PE_INVALID_IMAGE;
        free(context->path[depth]);
        context->path[depth] = label;
        if ((encoded_target & 0x80000000U) != 0U) {
            COMTRACE_PE_STATUS status;
            if (depth + 1U >= PE_RESOURCE_DEPTH_LIMIT) return COMTRACE_PE_INVALID_IMAGE;
            status = parse_resource_table(
                context, encoded_target & 0x7fffffffU, depth + 1U);
            if (status != COMTRACE_PE_SUCCESS) return status;
        } else {
            uint32_t data_rva, data_size, code_page;
            uint32_t language_id = 0U;
            int has_language_id = 0;
            size_t data_entry_offset, data_offset = 0U;
            COMTRACE_PE_STATUS status;
            uint32_t data_entry_relative = encoded_target;
            if (data_entry_relative > context->root_size ||
                context->root_size - data_entry_relative < 16U ||
                (size_t)data_entry_relative > SIZE_MAX - context->root_offset)
                return COMTRACE_PE_INVALID_IMAGE;
            data_entry_offset = context->root_offset + data_entry_relative;
            if (!pe_range_valid(context->size, data_entry_offset, 16U))
                return COMTRACE_PE_INVALID_IMAGE;
            memcpy(&data_rva, context->data + data_entry_offset, sizeof(data_rva));
            memcpy(&data_size, context->data + data_entry_offset + 4U, sizeof(data_size));
            memcpy(&code_page, context->data + data_entry_offset + 8U, sizeof(code_page));
            if (data_size != 0U &&
                !pe_map_rva(context->image, data_rva, data_size, context->size, &data_offset))
                return COMTRACE_PE_INVALID_IMAGE;
            if (depth == 2U && is_numeric) {
                language_id = numeric_id;
                has_language_id = 1;
            }
            status = append_resource(context,
                context->path[0],
                depth >= 1U ? context->path[1] : "unknown",
                depth >= 2U ? context->path[2] : "unknown",
                language_id, has_language_id,
                data_rva, data_size, code_page, data_offset);
            if (status != COMTRACE_PE_SUCCESS) return status;
        }
    }
    return COMTRACE_PE_SUCCESS;
}

static COMTRACE_PE_STATUS parse_resources(
    const unsigned char *data,
    size_t size,
    COMTRACE_PE_IMAGE *image,
    const COMTRACE_PE_DATA_DIRECTORY *directory)
{
    PE_RESOURCE_CONTEXT context;
    size_t root_offset;
    COMTRACE_PE_STATUS status;
    size_t index;
    if (directory->virtual_address == 0U && directory->size == 0U) return COMTRACE_PE_SUCCESS;
    if (directory->virtual_address == 0U || directory->size < 16U ||
        !pe_map_rva(image, directory->virtual_address, directory->size, size, &root_offset))
        return COMTRACE_PE_INVALID_IMAGE;
    memset(&context, 0, sizeof(context));
    context.data = data;
    context.size = size;
    context.image = image;
    context.root_offset = root_offset;
    context.root_size = directory->size;
    status = parse_resource_table(&context, 0U, 0U);
    for (index = 0U; index < PE_RESOURCE_DEPTH_LIMIT; ++index) free(context.path[index]);
    return status;
}

static COMTRACE_PE_STATUS append_tls_callback(COMTRACE_PE_IMAGE *image, uint32_t rva)
{
    COMTRACE_PE_TLS_CALLBACK *next;
    size_t count = image->tls_callback_count;
    if (count >= PE_TLS_CALLBACK_LIMIT || count >= SIZE_MAX / sizeof(*next))
        return COMTRACE_PE_INVALID_IMAGE;
    next = (COMTRACE_PE_TLS_CALLBACK *)realloc(
        image->tls_callbacks, (count + 1U) * sizeof(*next));
    if (next == NULL) return COMTRACE_PE_ALLOCATION_FAILED;
    image->tls_callbacks = next;
    next[count].rva = rva;
    image->tls_callback_count = count + 1U;
    return COMTRACE_PE_SUCCESS;
}

static COMTRACE_PE_STATUS va_to_rva(
    const COMTRACE_PE_IMAGE *image,
    uint64_t va,
    uint32_t *rva)
{
    uint64_t converted;
    if (va < image->image_base) return COMTRACE_PE_INVALID_IMAGE;
    converted = va - image->image_base;
    if (converted > UINT32_MAX || converted >= image->size_of_image)
        return COMTRACE_PE_INVALID_IMAGE;
    *rva = (uint32_t)converted;
    return COMTRACE_PE_SUCCESS;
}

static COMTRACE_PE_STATUS parse_tls(
    const unsigned char *data,
    size_t size,
    COMTRACE_PE_IMAGE *image,
    const COMTRACE_PE_DATA_DIRECTORY *directory)
{
    size_t directory_offset, pointer_size, minimum_size, index;
    uint64_t callbacks_va, start_va, end_va, index_va;
    COMTRACE_PE_STATUS status;
    if (directory->virtual_address == 0U && directory->size == 0U) return COMTRACE_PE_SUCCESS;
    pointer_size = image->is_64_bit ? 8U : 4U;
    minimum_size = image->is_64_bit ? 40U : 24U;
    if (directory->virtual_address == 0U || directory->size < minimum_size ||
        !pe_map_rva(image, directory->virtual_address, minimum_size, size, &directory_offset))
        return COMTRACE_PE_INVALID_IMAGE;
    if (image->is_64_bit) {
        memcpy(&start_va, data + directory_offset, 8U);
        memcpy(&end_va, data + directory_offset + 8U, 8U);
        memcpy(&index_va, data + directory_offset + 16U, 8U);
        memcpy(&callbacks_va, data + directory_offset + 24U, 8U);
        memcpy(&image->tls_zero_fill_size, data + directory_offset + 32U, 4U);
        memcpy(&image->tls_characteristics, data + directory_offset + 36U, 4U);
    } else {
        uint32_t values[4];
        memcpy(values, data + directory_offset, sizeof(values));
        start_va = values[0];
        end_va = values[1];
        index_va = values[2];
        callbacks_va = values[3];
        memcpy(&image->tls_zero_fill_size, data + directory_offset + 16U, 4U);
        memcpy(&image->tls_characteristics, data + directory_offset + 20U, 4U);
    }
    image->has_tls_directory = 1;
    image->tls_start_raw_data_va = start_va;
    image->tls_end_raw_data_va = end_va;
    image->tls_index_va = index_va;
    if (start_va != 0ULL && end_va < start_va) return COMTRACE_PE_INVALID_IMAGE;
    if (callbacks_va == 0ULL) return COMTRACE_PE_SUCCESS;
    {
        uint32_t callbacks_rva;
        size_t callbacks_offset;
        status = va_to_rva(image, callbacks_va, &callbacks_rva);
        if (status != COMTRACE_PE_SUCCESS ||
            !pe_map_rva(image, callbacks_rva, pointer_size, size, &callbacks_offset))
            return COMTRACE_PE_INVALID_IMAGE;
        for (index = 0U; index < PE_TLS_CALLBACK_LIMIT; ++index) {
            uint64_t callback_va = 0ULL;
            size_t item_offset;
            uint64_t item_rva64 = (uint64_t)callbacks_rva + index * pointer_size;
            uint32_t callback_rva;
            if (item_rva64 > UINT32_MAX ||
                !pe_map_rva(image, (uint32_t)item_rva64, pointer_size, size, &item_offset))
                return COMTRACE_PE_INVALID_IMAGE;
            if (image->is_64_bit) memcpy(&callback_va, data + item_offset, 8U);
            else {
                uint32_t callback32;
                memcpy(&callback32, data + item_offset, 4U);
                callback_va = callback32;
            }
            if (callback_va == 0ULL) return COMTRACE_PE_SUCCESS;
            status = va_to_rva(image, callback_va, &callback_rva);
            if (status != COMTRACE_PE_SUCCESS) return status;
            status = append_tls_callback(image, callback_rva);
            if (status != COMTRACE_PE_SUCCESS) return status;
        }
    }
    return COMTRACE_PE_INVALID_IMAGE;
}

static int load_config_read_u32(
    const unsigned char *data,
    size_t offset,
    size_t available,
    uint32_t *value)
{
    if (!pe_range_valid(available, offset, sizeof(*value))) return 0;
    memcpy(value, data + offset, sizeof(*value));
    return 1;
}

static int load_config_read_u64(
    const unsigned char *data,
    size_t offset,
    size_t available,
    uint64_t *value)
{
    if (!pe_range_valid(available, offset, sizeof(*value))) return 0;
    memcpy(value, data + offset, sizeof(*value));
    return 1;
}

static COMTRACE_PE_STATUS parse_load_config(
    const unsigned char *data,
    size_t size,
    COMTRACE_PE_IMAGE *image,
    const COMTRACE_PE_DATA_DIRECTORY *directory)
{
    size_t offset, available;
    uint32_t declared_size;
    const unsigned char *config;
    COMTRACE_PE_LOAD_CONFIG *output = &image->load_config;
    if (directory->virtual_address == 0U && directory->size == 0U) return COMTRACE_PE_SUCCESS;
    if (directory->virtual_address == 0U || directory->size < sizeof(uint32_t) ||
        !pe_map_rva(image, directory->virtual_address, sizeof(uint32_t), size, &offset))
        return COMTRACE_PE_INVALID_IMAGE;
    memcpy(&declared_size, data + offset, sizeof(declared_size));
    if (declared_size < sizeof(uint32_t) || declared_size > directory->size ||
        !pe_map_rva(image, directory->virtual_address, declared_size, size, &offset))
        return COMTRACE_PE_INVALID_IMAGE;
    config = data + offset;
    available = declared_size;
    memset(output, 0, sizeof(*output));
    output->declared_size = declared_size;
    if (available >= 8U) memcpy(&output->timestamp, config + 4U, 4U);
    if (available >= 12U) memcpy(&output->major_version, config + 8U, 2U);
    if (available >= 12U) memcpy(&output->minor_version, config + 10U, 2U);
    if (image->is_64_bit) {
        load_config_read_u64(config, 88U, available, &output->security_cookie_va);
        load_config_read_u64(config, 96U, available, &output->seh_handler_table_va);
        load_config_read_u64(config, 104U, available, &output->seh_handler_count);
        load_config_read_u64(config, 112U, available, &output->guard_cf_check_va);
        load_config_read_u64(config, 120U, available, &output->guard_cf_dispatch_va);
        load_config_read_u64(config, 128U, available, &output->guard_cf_function_table_va);
        load_config_read_u64(config, 136U, available, &output->guard_cf_function_count);
        load_config_read_u32(config, 144U, available, &output->guard_flags);
    } else {
        uint32_t value = 0U;
        if (load_config_read_u32(config, 60U, available, &value)) output->security_cookie_va = value;
        if (load_config_read_u32(config, 64U, available, &value)) output->seh_handler_table_va = value;
        if (load_config_read_u32(config, 68U, available, &value)) output->seh_handler_count = value;
        if (load_config_read_u32(config, 72U, available, &value)) output->guard_cf_check_va = value;
        if (load_config_read_u32(config, 76U, available, &value)) output->guard_cf_dispatch_va = value;
        if (load_config_read_u32(config, 80U, available, &value)) output->guard_cf_function_table_va = value;
        if (load_config_read_u32(config, 84U, available, &value)) output->guard_cf_function_count = value;
        load_config_read_u32(config, 88U, available, &output->guard_flags);
    }
    image->has_load_config = 1;
    return COMTRACE_PE_SUCCESS;
}

static int copy_bounded_ascii(
    const unsigned char *data,
    size_t size,
    size_t offset,
    size_t maximum_length,
    char **output)
{
    size_t length = 0U;
    char *copy;
    if (!pe_range_valid(size, offset, 0U)) return 0;
    while (length < maximum_length && length < size - offset && data[offset + length] != 0U) {
        if (data[offset + length] < 0x20U || data[offset + length] > 0x7eU) return 0;
        ++length;
    }
    if (length == maximum_length || length == size - offset) return 0;
    copy = (char *)malloc(length + 1U);
    if (copy == NULL) return -1;
    memcpy(copy, data + offset, length);
    copy[length] = '\0';
    *output = copy;
    return 1;
}

static void format_guid(const unsigned char *bytes, char output[37])
{
    GUID guid;
    memcpy(&guid, bytes, sizeof(guid));
    snprintf(output, 37U, "%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        (unsigned long)guid.Data1, (unsigned int)guid.Data2, (unsigned int)guid.Data3,
        (unsigned int)guid.Data4[0], (unsigned int)guid.Data4[1],
        (unsigned int)guid.Data4[2], (unsigned int)guid.Data4[3],
        (unsigned int)guid.Data4[4], (unsigned int)guid.Data4[5],
        (unsigned int)guid.Data4[6], (unsigned int)guid.Data4[7]);
}

static COMTRACE_PE_STATUS parse_debug_directory(
    const unsigned char *data,
    size_t size,
    COMTRACE_PE_IMAGE *image,
    const COMTRACE_PE_DATA_DIRECTORY *directory)
{
    size_t offset, count, index;
    if (directory->virtual_address == 0U && directory->size == 0U) return COMTRACE_PE_SUCCESS;
    if (directory->virtual_address == 0U || directory->size == 0U ||
        directory->size % sizeof(IMAGE_DEBUG_DIRECTORY) != 0U ||
        !pe_map_rva(image, directory->virtual_address, directory->size, size, &offset))
        return COMTRACE_PE_INVALID_IMAGE;
    count = directory->size / sizeof(IMAGE_DEBUG_DIRECTORY);
    if (count > PE_DEBUG_ENTRY_LIMIT) return COMTRACE_PE_INVALID_IMAGE;
    for (index = 0U; index < count; ++index) {
        IMAGE_DEBUG_DIRECTORY descriptor;
        COMTRACE_PE_DEBUG_ENTRY *next;
        COMTRACE_PE_DEBUG_ENTRY *entry;
        size_t descriptor_offset = offset + index * sizeof(descriptor);
        size_t data_offset = 0U;
        int mapped = 0;
        memcpy(&descriptor, data + descriptor_offset, sizeof(descriptor));
        if (descriptor.SizeOfData != 0U) {
            if (descriptor.PointerToRawData != 0U &&
                pe_range_valid(size, descriptor.PointerToRawData, descriptor.SizeOfData)) {
                data_offset = descriptor.PointerToRawData;
                mapped = 1;
            } else if (descriptor.AddressOfRawData != 0U) {
                mapped = pe_map_rva(image, descriptor.AddressOfRawData,
                    descriptor.SizeOfData, size, &data_offset);
            }
            if (!mapped) return COMTRACE_PE_INVALID_IMAGE;
        }
        next = (COMTRACE_PE_DEBUG_ENTRY *)realloc(
            image->debug_entries, (image->debug_entry_count + 1U) * sizeof(*next));
        if (next == NULL) return COMTRACE_PE_ALLOCATION_FAILED;
        image->debug_entries = next;
        entry = &next[image->debug_entry_count];
        memset(entry, 0, sizeof(*entry));
        entry->type = descriptor.Type;
        entry->data_size = descriptor.SizeOfData;
        entry->data_rva = descriptor.AddressOfRawData;
        entry->data_offset = descriptor.PointerToRawData;
        entry->timestamp = descriptor.TimeDateStamp;
        entry->major_version = descriptor.MajorVersion;
        entry->minor_version = descriptor.MinorVersion;
        if (descriptor.Type == IMAGE_DEBUG_TYPE_CODEVIEW && descriptor.SizeOfData >= 24U &&
            memcmp(data + data_offset, "RSDS", 4U) == 0) {
            int copied;
            memcpy(&entry->pdb_age, data + data_offset + 20U, sizeof(entry->pdb_age));
            format_guid(data + data_offset + 4U, entry->pdb_guid);
            copied = copy_bounded_ascii(data, data_offset + descriptor.SizeOfData,
                data_offset + 24U, descriptor.SizeOfData - 24U, &entry->pdb_path);
            if (copied < 0) return COMTRACE_PE_ALLOCATION_FAILED;
            if (copied == 0) return COMTRACE_PE_INVALID_IMAGE;
            entry->has_pdb_info = 1;
        }
        ++image->debug_entry_count;
    }
    return COMTRACE_PE_SUCCESS;
}

COMTRACE_PE_STATUS comtrace_pe_inspect_extra_data(
    const unsigned char *data,
    size_t size,
    COMTRACE_PE_IMAGE *image,
    const COMTRACE_PE_DATA_DIRECTORY *resource_directory,
    const COMTRACE_PE_DATA_DIRECTORY *tls_directory,
    const COMTRACE_PE_DATA_DIRECTORY *load_config_directory,
    const COMTRACE_PE_DATA_DIRECTORY *debug_directory)
{
    COMTRACE_PE_STATUS status;
    if (data == NULL || image == NULL || resource_directory == NULL ||
        tls_directory == NULL || load_config_directory == NULL || debug_directory == NULL)
        return COMTRACE_PE_INVALID_ARGUMENT;
    status = parse_resources(data, size, image, resource_directory);
    if (status == COMTRACE_PE_SUCCESS)
        status = parse_tls(data, size, image, tls_directory);
    if (status == COMTRACE_PE_SUCCESS)
        status = parse_load_config(data, size, image, load_config_directory);
    if (status == COMTRACE_PE_SUCCESS)
        status = parse_debug_directory(data, size, image, debug_directory);
    return status;
}
