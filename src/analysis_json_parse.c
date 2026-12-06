#include "comtrace_analysis.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_DEPTH 64U
#define JSON_MAX_NODES 1000000U
#define JSON_MAX_LENGTH (64U * 1024U * 1024U)

typedef enum {
    JSON_NULL,
    JSON_BOOLEAN,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} JSON_TYPE;

typedef struct JSON_NODE {
    JSON_TYPE type;
    char *text;
    int boolean_value;
    struct JSON_NODE **items;
    char **keys;
    size_t count;
    size_t capacity;
    size_t start;
    size_t end;
} JSON_NODE;

typedef struct {
    const unsigned char *data;
    size_t length;
    size_t position;
    size_t nodes;
    int allocation_failed;
} JSON_PARSER;

static void node_destroy(JSON_NODE *node)
{
    size_t index;
    if (node == NULL) return;
    free(node->text);
    for (index = 0U; index < node->count; ++index) {
        node_destroy(node->items[index]);
        free(node->keys != NULL ? node->keys[index] : NULL);
    }
    free(node->items);
    free(node->keys);
    free(node);
}

static void skip_space(JSON_PARSER *parser)
{
    while (parser->position < parser->length) {
        unsigned char value = parser->data[parser->position];
        if (value != ' ' && value != '\t' && value != '\r' && value != '\n') break;
        ++parser->position;
    }
}

static int append_byte(char **buffer, size_t *length, size_t *capacity, unsigned char value)
{
    char *next;
    size_t needed;
    if (*length > SIZE_MAX - 2U) return 0;
    needed = *length + 2U;
    if (needed > *capacity) {
        size_t next_capacity = *capacity == 0U ? 32U : *capacity;
        while (next_capacity < needed) {
            if (next_capacity > SIZE_MAX / 2U) { next_capacity = needed; break; }
            next_capacity *= 2U;
        }
        next = (char *)realloc(*buffer, next_capacity);
        if (next == NULL) return 0;
        *buffer = next;
        *capacity = next_capacity;
    }
    (*buffer)[(*length)++] = (char)value;
    (*buffer)[*length] = '\0';
    return 1;
}

static int append_codepoint(char **buffer, size_t *length, size_t *capacity, unsigned int codepoint)
{
    if (codepoint == 0U || codepoint > 0x10ffffU ||
        (codepoint >= 0xd800U && codepoint <= 0xdfffU)) return 0;
    if (codepoint <= 0x7fU) return append_byte(buffer, length, capacity, (unsigned char)codepoint);
    if (codepoint <= 0x7ffU) {
        return append_byte(buffer, length, capacity, (unsigned char)(0xc0U | (codepoint >> 6U))) &&
            append_byte(buffer, length, capacity, (unsigned char)(0x80U | (codepoint & 0x3fU)));
    }
    if (codepoint <= 0xffffU) {
        return append_byte(buffer, length, capacity, (unsigned char)(0xe0U | (codepoint >> 12U))) &&
            append_byte(buffer, length, capacity, (unsigned char)(0x80U | ((codepoint >> 6U) & 0x3fU))) &&
            append_byte(buffer, length, capacity, (unsigned char)(0x80U | (codepoint & 0x3fU)));
    }
    return append_byte(buffer, length, capacity, (unsigned char)(0xf0U | (codepoint >> 18U))) &&
        append_byte(buffer, length, capacity, (unsigned char)(0x80U | ((codepoint >> 12U) & 0x3fU))) &&
        append_byte(buffer, length, capacity, (unsigned char)(0x80U | ((codepoint >> 6U) & 0x3fU))) &&
        append_byte(buffer, length, capacity, (unsigned char)(0x80U | (codepoint & 0x3fU)));
}

static int read_hex4(JSON_PARSER *parser, unsigned int *value)
{
    unsigned int result = 0U;
    size_t index;
    if (parser->length - parser->position < 4U) return 0;
    for (index = 0U; index < 4U; ++index) {
        unsigned char c = parser->data[parser->position++];
        result <<= 4U;
        if (c >= '0' && c <= '9') result |= (unsigned int)(c - '0');
        else if (c >= 'a' && c <= 'f') result |= (unsigned int)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') result |= (unsigned int)(c - 'A' + 10);
        else return 0;
    }
    *value = result;
    return 1;
}

static char *parse_string(JSON_PARSER *parser)
{
    char *buffer = NULL;
    size_t length = 0U, capacity = 0U;
    if (parser->position >= parser->length || parser->data[parser->position++] != '"') return NULL;
    while (parser->position < parser->length) {
        unsigned char c = parser->data[parser->position++];
        if (c == '"') {
            if (buffer == NULL) {
                buffer = (char *)calloc(1U, 1U);
                if (buffer == NULL) parser->allocation_failed = 1;
            }
            return buffer;
        }
        if (c < 0x20U) break;
        if (c == '\\') {
            unsigned int codepoint;
            if (parser->position >= parser->length) break;
            c = parser->data[parser->position++];
            switch (c) {
            case '"': case '\\': case '/':
                if (!append_byte(&buffer, &length, &capacity, c)) goto allocation_failure;
                break;
            case 'b': if (!append_byte(&buffer, &length, &capacity, '\b')) goto allocation_failure; break;
            case 'f': if (!append_byte(&buffer, &length, &capacity, '\f')) goto allocation_failure; break;
            case 'n': if (!append_byte(&buffer, &length, &capacity, '\n')) goto allocation_failure; break;
            case 'r': if (!append_byte(&buffer, &length, &capacity, '\r')) goto allocation_failure; break;
            case 't': if (!append_byte(&buffer, &length, &capacity, '\t')) goto allocation_failure; break;
            case 'u':
                if (!read_hex4(parser, &codepoint)) goto invalid;
                if (codepoint >= 0xd800U && codepoint <= 0xdbffU) {
                    unsigned int low;
                    if (parser->length - parser->position < 6U ||
                        parser->data[parser->position] != '\\' ||
                        parser->data[parser->position + 1U] != 'u') goto invalid;
                    parser->position += 2U;
                    if (!read_hex4(parser, &low) || low < 0xdc00U || low > 0xdfffU) goto invalid;
                    codepoint = 0x10000U + ((codepoint - 0xd800U) << 10U) + (low - 0xdc00U);
                }
                if (!append_codepoint(&buffer, &length, &capacity, codepoint)) goto invalid;
                break;
            default: goto invalid;
            }
        } else {
            if (c >= 0x80U) {
                unsigned int need, codepoint, minimum;
                if (c >= 0xc2U && c <= 0xdfU) { need = 1U; codepoint = c & 0x1fU; minimum = 0x80U; }
                else if (c >= 0xe0U && c <= 0xefU) { need = 2U; codepoint = c & 0x0fU; minimum = 0x800U; }
                else if (c >= 0xf0U && c <= 0xf4U) { need = 3U; codepoint = c & 0x07U; minimum = 0x10000U; }
                else goto invalid;
                if (parser->length - parser->position < need) goto invalid;
                if (!append_byte(&buffer, &length, &capacity, c)) goto allocation_failure;
                while (need-- != 0U) {
                    unsigned char continuation = parser->data[parser->position++];
                    if ((continuation & 0xc0U) != 0x80U) goto invalid;
                    codepoint = (codepoint << 6U) | (continuation & 0x3fU);
                    if (!append_byte(&buffer, &length, &capacity, continuation)) goto allocation_failure;
                }
                if (codepoint < minimum || codepoint > 0x10ffffU ||
                    (codepoint >= 0xd800U && codepoint <= 0xdfffU)) goto invalid;
            } else if (!append_byte(&buffer, &length, &capacity, c)) goto allocation_failure;
        }
    }
invalid:
    free(buffer);
    return NULL;
allocation_failure:
    parser->allocation_failed = 1;
    free(buffer);
    return NULL;
}

static JSON_NODE *new_node(JSON_PARSER *parser, JSON_TYPE type)
{
    JSON_NODE *node;
    if (++parser->nodes > JSON_MAX_NODES) return NULL;
    node = (JSON_NODE *)calloc(1U, sizeof(*node));
    if (node == NULL) parser->allocation_failed = 1;
    else node->type = type;
    return node;
}

static int add_child(JSON_PARSER *parser, JSON_NODE *parent, JSON_NODE *child, char *key)
{
    JSON_NODE **next_items;
    char **next_keys;
    size_t capacity;
    if (parent->count == parent->capacity) {
        capacity = parent->capacity == 0U ? 4U : parent->capacity * 2U;
        if (capacity < parent->capacity || capacity > SIZE_MAX / sizeof(*next_items)) return 0;
        next_items = (JSON_NODE **)realloc(parent->items, capacity * sizeof(*next_items));
        if (next_items == NULL) { parser->allocation_failed = 1; return 0; }
        parent->items = next_items;
        if (parent->type == JSON_OBJECT) {
            if (capacity > SIZE_MAX / sizeof(*next_keys)) return 0;
            next_keys = (char **)realloc(parent->keys, capacity * sizeof(*next_keys));
            if (next_keys == NULL) { parser->allocation_failed = 1; return 0; }
            parent->keys = next_keys;
        }
        parent->capacity = capacity;
    }
    parent->items[parent->count] = child;
    if (parent->type == JSON_OBJECT) parent->keys[parent->count] = key;
    ++parent->count;
    return 1;
}

static JSON_NODE *parse_value(JSON_PARSER *parser, unsigned int depth);

static JSON_NODE *parse_array(JSON_PARSER *parser, unsigned int depth)
{
    JSON_NODE *array = new_node(parser, JSON_ARRAY);
    if (array == NULL) return NULL;
    ++parser->position;
    skip_space(parser);
    if (parser->position < parser->length && parser->data[parser->position] == ']') {
        ++parser->position;
        return array;
    }
    for (;;) {
        JSON_NODE *item = parse_value(parser, depth + 1U);
        if (item == NULL || !add_child(parser, array, item, NULL)) {
            node_destroy(item); node_destroy(array); return NULL;
        }
        skip_space(parser);
        if (parser->position >= parser->length) break;
        if (parser->data[parser->position++] == ']') return array;
        if (parser->data[parser->position - 1U] != ',') break;
        skip_space(parser);
    }
    node_destroy(array);
    return NULL;
}

static JSON_NODE *parse_object(JSON_PARSER *parser, unsigned int depth)
{
    JSON_NODE *object = new_node(parser, JSON_OBJECT);
    if (object == NULL) return NULL;
    ++parser->position;
    skip_space(parser);
    if (parser->position < parser->length && parser->data[parser->position] == '}') {
        ++parser->position;
        return object;
    }
    for (;;) {
        char *key;
        JSON_NODE *value;
        size_t index;
        if (parser->position >= parser->length || parser->data[parser->position] != '"') break;
        key = parse_string(parser);
        if (key == NULL) { node_destroy(object); return NULL; }
        for (index = 0U; index < object->count; ++index) {
            if (strcmp(object->keys[index], key) == 0) { free(key); node_destroy(object); return NULL; }
        }
        skip_space(parser);
        if (parser->position >= parser->length || parser->data[parser->position++] != ':') {
            free(key); node_destroy(object); return NULL;
        }
        skip_space(parser);
        value = parse_value(parser, depth + 1U);
        if (value == NULL || !add_child(parser, object, value, key)) {
            free(key); node_destroy(value); node_destroy(object); return NULL;
        }
        skip_space(parser);
        if (parser->position >= parser->length) break;
        if (parser->data[parser->position++] == '}') return object;
        if (parser->data[parser->position - 1U] != ',') break;
        skip_space(parser);
    }
    node_destroy(object);
    return NULL;
}

static JSON_NODE *parse_number(JSON_PARSER *parser)
{
    size_t start = parser->position;
    JSON_NODE *node;
    if (parser->data[parser->position] == '-') ++parser->position;
    if (parser->position >= parser->length) return NULL;
    if (parser->data[parser->position] == '0') ++parser->position;
    else {
        if (parser->data[parser->position] < '1' || parser->data[parser->position] > '9') return NULL;
        while (parser->position < parser->length &&
            parser->data[parser->position] >= '0' && parser->data[parser->position] <= '9') ++parser->position;
    }
    if (parser->position < parser->length && parser->data[parser->position] == '.') {
        ++parser->position;
        if (parser->position >= parser->length || parser->data[parser->position] < '0' || parser->data[parser->position] > '9') return NULL;
        while (parser->position < parser->length &&
            parser->data[parser->position] >= '0' && parser->data[parser->position] <= '9') ++parser->position;
    }
    if (parser->position < parser->length &&
        (parser->data[parser->position] == 'e' || parser->data[parser->position] == 'E')) {
        ++parser->position;
        if (parser->position < parser->length &&
            (parser->data[parser->position] == '+' || parser->data[parser->position] == '-')) ++parser->position;
        if (parser->position >= parser->length || parser->data[parser->position] < '0' || parser->data[parser->position] > '9') return NULL;
        while (parser->position < parser->length &&
            parser->data[parser->position] >= '0' && parser->data[parser->position] <= '9') ++parser->position;
    }
    node = new_node(parser, JSON_NUMBER);
    if (node == NULL) return NULL;
    node->text = (char *)malloc(parser->position - start + 1U);
    if (node->text == NULL) { parser->allocation_failed = 1; node_destroy(node); return NULL; }
    memcpy(node->text, parser->data + start, parser->position - start);
    node->text[parser->position - start] = '\0';
    return node;
}

static JSON_NODE *parse_value(JSON_PARSER *parser, unsigned int depth)
{
    JSON_NODE *node = NULL;
    size_t start = parser->position;
    if (depth > JSON_MAX_DEPTH || parser->position >= parser->length) return NULL;
    switch (parser->data[parser->position]) {
    case '{': node = parse_object(parser, depth); break;
    case '[': node = parse_array(parser, depth); break;
    case '"':
        node = new_node(parser, JSON_STRING);
        if (node == NULL) return NULL;
        node->text = parse_string(parser);
        if (node->text == NULL) { node_destroy(node); return NULL; }
        break;
    case 't':
        if (parser->length - parser->position < 4U || memcmp(parser->data + parser->position, "true", 4U) != 0) return NULL;
        parser->position += 4U; node = new_node(parser, JSON_BOOLEAN); if (node != NULL) node->boolean_value = 1; break;
    case 'f':
        if (parser->length - parser->position < 5U || memcmp(parser->data + parser->position, "false", 5U) != 0) return NULL;
        parser->position += 5U; node = new_node(parser, JSON_BOOLEAN); break;
    case 'n':
        if (parser->length - parser->position < 4U || memcmp(parser->data + parser->position, "null", 4U) != 0) return NULL;
        parser->position += 4U; node = new_node(parser, JSON_NULL); break;
    default:
        if (parser->data[parser->position] == '-' ||
            (parser->data[parser->position] >= '0' && parser->data[parser->position] <= '9')) node = parse_number(parser);
        break;
    }
    if (node != NULL) { node->start = start; node->end = parser->position; }
    return node;
}

static JSON_NODE *member(const JSON_NODE *object, const char *key)
{
    size_t index;
    if (object == NULL || object->type != JSON_OBJECT) return NULL;
    for (index = 0U; index < object->count; ++index)
        if (strcmp(object->keys[index], key) == 0) return object->items[index];
    return NULL;
}

static int allowed_members(const JSON_NODE *object, const char *const *allowed, size_t count)
{
    size_t index, other;
    if (object == NULL || object->type != JSON_OBJECT) return 0;
    for (index = 0U; index < object->count; ++index) {
        for (other = 0U; other < count; ++other)
            if (strcmp(object->keys[index], allowed[other]) == 0) break;
        if (other == count) return 0;
    }
    return 1;
}

static const char *string_value(const JSON_NODE *node)
{
    return node != NULL && node->type == JSON_STRING ? node->text : NULL;
}

static int signed_value(const JSON_NODE *node, long long *value)
{
    char *end;
    long long parsed;
    if (node == NULL || node->type != JSON_NUMBER || node->text == NULL ||
        strchr(node->text, '.') != NULL || strchr(node->text, 'e') != NULL || strchr(node->text, 'E') != NULL) return 0;
    errno = 0;
    parsed = strtoll(node->text, &end, 10);
    if (errno == ERANGE || *end != '\0') return 0;
    *value = parsed;
    return 1;
}

static int unsigned_value(const JSON_NODE *node, unsigned long long *value)
{
    char *end;
    unsigned long long parsed;
    if (node == NULL || node->type != JSON_NUMBER || node->text == NULL || node->text[0] == '-' ||
        strchr(node->text, '.') != NULL || strchr(node->text, 'e') != NULL || strchr(node->text, 'E') != NULL) return 0;
    errno = 0;
    parsed = strtoull(node->text, &end, 10);
    if (errno == ERANGE || *end != '\0') return 0;
    *value = parsed;
    return 1;
}

static int parse_properties(const JSON_NODE *node, COMTRACE_ANALYSIS_PROPERTY_INPUT **items, size_t *count)
{
    size_t index;
    COMTRACE_ANALYSIS_PROPERTY_INPUT *properties;
    *items = NULL; *count = 0U;
    if (node == NULL) return 1;
    if (node->type != JSON_OBJECT || node->count > SIZE_MAX / sizeof(*properties)) return 0;
    properties = node->count == 0U ? NULL :
        (COMTRACE_ANALYSIS_PROPERTY_INPUT *)calloc(node->count, sizeof(*properties));
    if (node->count != 0U && properties == NULL) return -1;
    for (index = 0U; index < node->count; ++index) {
        if (node->items[index]->type != JSON_STRING) { free(properties); return 0; }
        properties[index].key = node->keys[index];
        properties[index].value = node->items[index]->text;
    }
    *items = properties; *count = node->count;
    return 1;
}

static int parse_string_array(const JSON_NODE *node, const char ***values, size_t *count)
{
    size_t index;
    const char **items;
    *values = NULL; *count = 0U;
    if (node == NULL || node->type != JSON_ARRAY || node->count > SIZE_MAX / sizeof(*items)) return 0;
    items = node->count == 0U ? NULL : (const char **)calloc(node->count, sizeof(*items));
    if (node->count != 0U && items == NULL) return -1;
    for (index = 0U; index < node->count; ++index) {
        items[index] = string_value(node->items[index]);
        if (items[index] == NULL) { free(items); return 0; }
    }
    *values = items; *count = node->count;
    return 1;
}

static int get_required_string(const JSON_NODE *object, const char *key, const char **value)
{
    *value = string_value(member(object, key));
    return *value != NULL;
}

static int get_optional_string(const JSON_NODE *object, const char *key, const char **value)
{
    JSON_NODE *node = member(object, key);
    if (node == NULL) { *value = NULL; return 1; }
    *value = string_value(node);
    return *value != NULL;
}

static int get_optional_unsigned(const JSON_NODE *object, const char *key,
    int *present, unsigned long long *value)
{
    JSON_NODE *node = member(object, key);
    *present = node != NULL;
    return node == NULL || unsigned_value(node, value);
}

static int get_optional_uint(const JSON_NODE *object, const char *key,
    int *present, unsigned int *value)
{
    unsigned long long parsed = 0U;
    if (!get_optional_unsigned(object, key, present, &parsed) || parsed > UINT32_MAX) return 0;
    if (*present) *value = (unsigned int)parsed;
    return 1;
}

static int parse_source(JSON_NODE *node, COMTRACE_ANALYSIS_DOCUMENT *document)
{
    static const char *const allowed[] = { "source_id", "kind", "locator", "content_hash", "architecture", "metadata" };
    static const char *const hash_allowed[] = { "algorithm", "value" };
    COMTRACE_ANALYSIS_SOURCE_INPUT input;
    COMTRACE_ANALYSIS_SOURCE_DETAILS details;
    COMTRACE_ANALYSIS_PROPERTY_INPUT *properties = NULL;
    size_t property_count = 0U;
    const char *hash_algorithm = NULL, *hash_value = NULL, *architecture = NULL;
    JSON_NODE *hash;
    int property_status;
    COMTRACE_ANALYSIS_STATUS status;
    if (!allowed_members(node, allowed, sizeof(allowed) / sizeof(allowed[0])) ||
        !get_required_string(node, "source_id", &input.source_id) ||
        !get_required_string(node, "kind", &input.kind) ||
        !get_optional_string(node, "locator", &input.locator) ||
        !get_optional_string(node, "architecture", &architecture)) return 0;
    hash = member(node, "content_hash");
    if (hash != NULL) {
        if (!allowed_members(hash, hash_allowed, 2U) ||
            !get_required_string(hash, "algorithm", &hash_algorithm) ||
            !get_required_string(hash, "value", &hash_value)) return 0;
    }
    property_status = parse_properties(member(node, "metadata"), &properties, &property_count);
    if (property_status <= 0) return property_status;
    status = comtrace_analysis_document_add_source(document, &input);
    if (status == COMTRACE_ANALYSIS_SUCCESS &&
        (hash_algorithm != NULL || architecture != NULL || property_count != 0U)) {
        details.content_hash_algorithm = hash_algorithm;
        details.content_hash_value = hash_value;
        details.architecture = architecture;
        details.metadata = properties;
        details.metadata_count = property_count;
        status = comtrace_analysis_document_set_source_details(document, input.source_id, &details);
    }
    free(properties);
    return status == COMTRACE_ANALYSIS_SUCCESS ? 1 : status == COMTRACE_ANALYSIS_ALLOCATION_FAILED ? -1 : 0;
}

static int parse_entity(JSON_NODE *node, COMTRACE_ANALYSIS_DOCUMENT *document)
{
    static const char *const allowed[] = { "entity_id", "type", "identity", "attributes", "evidence_ids" };
    COMTRACE_ANALYSIS_ENTITY_INPUT input;
    COMTRACE_ANALYSIS_PROPERTY_INPUT *identity = NULL, *attributes = NULL;
    const char **evidence_ids = NULL;
    size_t identity_count = 0U, attribute_count = 0U, evidence_count = 0U;
    int result;
    COMTRACE_ANALYSIS_STATUS status;
    if (!allowed_members(node, allowed, 5U) ||
        !get_required_string(node, "entity_id", &input.entity_id) ||
        !get_required_string(node, "type", &input.type)) return 0;
    result = parse_properties(member(node, "identity"), &identity, &identity_count);
    if (result <= 0) return result;
    result = parse_properties(member(node, "attributes"), &attributes, &attribute_count);
    if (result <= 0) { free(identity); return result; }
    if (member(node, "evidence_ids") != NULL) {
        result = parse_string_array(member(node, "evidence_ids"), &evidence_ids, &evidence_count);
        if (result <= 0) { free(identity); free(attributes); return result; }
    }
    input.evidence_ids = evidence_ids; input.evidence_count = evidence_count;
    status = comtrace_analysis_document_add_entity_full(document, &input,
        identity, identity_count, attributes, attribute_count);
    free(identity); free(attributes); free(evidence_ids);
    return status == COMTRACE_ANALYSIS_SUCCESS ? 1 : status == COMTRACE_ANALYSIS_ALLOCATION_FAILED ? -1 : 0;
}

static int parse_evidence(JSON_NODE *node, COMTRACE_ANALYSIS_DOCUMENT *document)
{
    static const char *const allowed[] = { "evidence_id", "kind", "source_references", "observed_value", "decoder", "notes" };
    static const char *const reference_allowed[] = { "source_id", "record_index", "byte_offset", "byte_length", "provider_id", "event_id", "event_version", "field_path", "timestamp", "raw_value" };
    static const char *const timestamp_allowed[] = { "value", "clock_domain", "frequency" };
    static const char *const decoder_allowed[] = { "name", "version" };
    COMTRACE_ANALYSIS_EVIDENCE_INPUT input;
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT *references = NULL;
    COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT *details = NULL;
    COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT evidence_details;
    JSON_NODE *reference_array, *decoder;
    const char *observed = NULL, *notes = NULL;
    size_t index, count;
    int result = 1;
    COMTRACE_ANALYSIS_STATUS status;
    if (!allowed_members(node, allowed, 6U) ||
        !get_required_string(node, "evidence_id", &input.evidence_id) ||
        !get_required_string(node, "kind", &input.kind) ||
        !get_optional_string(node, "observed_value", &observed) ||
        !get_optional_string(node, "notes", &notes)) return 0;
    reference_array = member(node, "source_references");
    if (reference_array == NULL || reference_array->type != JSON_ARRAY ||
        reference_array->count == 0U ||
        reference_array->count > SIZE_MAX / sizeof(*references)) return 0;
    count = reference_array->count;
    references = (COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT *)calloc(count, sizeof(*references));
    details = (COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT *)calloc(count, sizeof(*details));
    if (references == NULL || details == NULL) { free(references); free(details); return -1; }
    for (index = 0U; index < count; ++index) {
        JSON_NODE *item = reference_array->items[index], *timestamp;
        const char *clock_domain = NULL, *raw_value = NULL;
        long long timestamp_value = 0, frequency = 0;
        unsigned long long numeric = 0U;
        if (!allowed_members(item, reference_allowed, 10U) ||
            !get_required_string(item, "source_id", &references[index].source_id) ||
            !get_optional_unsigned(item, "record_index", &details[index].has_record_index, &details[index].record_index) ||
            !get_optional_unsigned(item, "byte_offset", &details[index].has_byte_offset, &details[index].byte_offset) ||
            !get_optional_unsigned(item, "byte_length", &details[index].has_byte_length, &details[index].byte_length) ||
            !get_optional_string(item, "provider_id", &details[index].provider_id) ||
            !get_optional_uint(item, "event_id", &details[index].has_event_id, &details[index].event_id) ||
            !get_optional_uint(item, "event_version", &details[index].has_event_version, &details[index].event_version) ||
            !get_optional_string(item, "field_path", &details[index].field_path) ||
            !get_optional_string(item, "raw_value", &raw_value)) { result = 0; break; }
        timestamp = member(item, "timestamp");
        if (timestamp != NULL) {
            if (!allowed_members(timestamp, timestamp_allowed, 3U) ||
                !signed_value(member(timestamp, "value"), &timestamp_value) ||
                !get_required_string(timestamp, "clock_domain", &clock_domain)) { result = 0; break; }
            details[index].has_timestamp = 1;
            details[index].timestamp_value = timestamp_value;
            details[index].timestamp_clock_domain = clock_domain;
            if (member(timestamp, "frequency") != NULL) {
                if (!signed_value(member(timestamp, "frequency"), &frequency)) { result = 0; break; }
                details[index].has_timestamp_frequency = 1;
                details[index].timestamp_frequency = frequency;
            }
        }
        details[index].raw_value = raw_value;
        (void)numeric;
    }
    if (result == 1) {
        decoder = member(node, "decoder");
        evidence_details.observed_value = observed;
        evidence_details.notes = notes;
        evidence_details.decoder_name = NULL;
        evidence_details.decoder_version = NULL;
        if (decoder != NULL) {
            if (!allowed_members(decoder, decoder_allowed, 2U) ||
                !get_required_string(decoder, "name", &evidence_details.decoder_name) ||
                !get_required_string(decoder, "version", &evidence_details.decoder_version)) result = 0;
        }
        if (result == 1) {
            input.source_references = references;
            input.source_reference_count = count;
            status = comtrace_analysis_document_add_evidence_full(document, &input, details, &evidence_details);
            if (status != COMTRACE_ANALYSIS_SUCCESS)
                result = status == COMTRACE_ANALYSIS_ALLOCATION_FAILED ? -1 : 0;
        }
    }
    free(references); free(details);
    return result;
}

static int parse_relationship(JSON_NODE *node, COMTRACE_ANALYSIS_DOCUMENT *document)
{
    static const char *const allowed[] = { "relationship_id", "source_entity_id", "target_entity_id", "type", "state", "confidence", "evidence_ids", "attributes" };
    COMTRACE_ANALYSIS_RELATIONSHIP_INPUT input;
    COMTRACE_ANALYSIS_PROPERTY_INPUT *attributes = NULL;
    const char **evidence_ids = NULL;
    size_t attribute_count = 0U, evidence_count = 0U;
    int result;
    COMTRACE_ANALYSIS_STATUS status;
    if (!allowed_members(node, allowed, 8U) ||
        !get_required_string(node, "relationship_id", &input.relationship_id) ||
        !get_required_string(node, "source_entity_id", &input.source_entity_id) ||
        !get_required_string(node, "target_entity_id", &input.target_entity_id) ||
        !get_required_string(node, "type", &input.type) ||
        !get_required_string(node, "state", &input.state) ||
        !get_required_string(node, "confidence", &input.confidence) ||
        !member(node, "evidence_ids")) return 0;
    result = parse_string_array(member(node, "evidence_ids"), &evidence_ids, &evidence_count);
    if (result <= 0) return result;
    result = parse_properties(member(node, "attributes"), &attributes, &attribute_count);
    if (result <= 0) { free(evidence_ids); return result; }
    input.evidence_ids = evidence_ids; input.evidence_count = evidence_count;
    input.attributes = attributes; input.attribute_count = attribute_count;
    status = comtrace_analysis_document_add_relationship(document, &input);
    free(evidence_ids); free(attributes);
    return status == COMTRACE_ANALYSIS_SUCCESS ? 1 : status == COMTRACE_ANALYSIS_ALLOCATION_FAILED ? -1 : 0;
}

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_from_json(
    const char *json,
    size_t length,
    COMTRACE_ANALYSIS_DOCUMENT *document)
{
    static const char *const root_allowed[] = { "schema_id", "schema_version", "document_id", "created_at", "sources", "entities", "relationships", "evidence", "extensions" };
    static const char *const created_allowed[] = { "value", "clock_domain", "frequency" };
    JSON_PARSER parser;
    JSON_NODE *root = NULL, *created;
    COMTRACE_ANALYSIS_DOCUMENT parsed;
    const char *schema_id, *document_id, *clock_domain;
    long long created_value, created_frequency = 0;
    size_t index;
    int result = 1;
    COMTRACE_ANALYSIS_STATUS status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;

    if (json == NULL || document == NULL || length == 0U || length > JSON_MAX_LENGTH) return COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    memset(&parser, 0, sizeof(parser));
    parser.data = (const unsigned char *)json;
    parser.length = length;
    skip_space(&parser);
    root = parse_value(&parser, 0U);
    if (root == NULL) {
        status = parser.allocation_failed ? COMTRACE_ANALYSIS_ALLOCATION_FAILED : COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        goto cleanup;
    }
    skip_space(&parser);
    if (parser.position != parser.length ||
        !allowed_members(root, root_allowed, sizeof(root_allowed) / sizeof(root_allowed[0])) ||
        !get_required_string(root, "schema_id", &schema_id) ||
        strcmp(schema_id, COMTRACE_ANALYSIS_SCHEMA_ID) != 0) goto cleanup;
    {
        unsigned long long version;
        if (!unsigned_value(member(root, "schema_version"), &version) || version != COMTRACE_ANALYSIS_SCHEMA_VERSION) goto cleanup;
    }
    if (!get_required_string(root, "document_id", &document_id)) goto cleanup;
    created = member(root, "created_at");
    if (!allowed_members(created, created_allowed, 3U) ||
        !signed_value(member(created, "value"), &created_value) ||
        !get_required_string(created, "clock_domain", &clock_domain)) goto cleanup;
    if (member(created, "frequency") != NULL &&
        !signed_value(member(created, "frequency"), &created_frequency)) goto cleanup;
    if (member(root, "sources") == NULL || member(root, "sources")->type != JSON_ARRAY ||
        member(root, "entities") == NULL || member(root, "entities")->type != JSON_ARRAY ||
        member(root, "relationships") == NULL || member(root, "relationships")->type != JSON_ARRAY ||
        member(root, "evidence") == NULL || member(root, "evidence")->type != JSON_ARRAY) goto cleanup;

    comtrace_analysis_document_init(&parsed);
    if (member(root, "extensions") != NULL) {
        JSON_NODE *extensions = member(root, "extensions");
        size_t extension_length;
        if (extensions->type != JSON_OBJECT || extensions->end < extensions->start) goto cleanup_parsed;
        extension_length = extensions->end - extensions->start;
        parsed.extensions_json = (char *)malloc(extension_length + 1U);
        if (parsed.extensions_json == NULL) { status = COMTRACE_ANALYSIS_ALLOCATION_FAILED; goto cleanup_parsed; }
        memcpy(parsed.extensions_json, json + extensions->start, extension_length);
        parsed.extensions_json[extension_length] = '\0';
    }
    status = comtrace_analysis_document_set_metadata_ex(&parsed, document_id,
        created_value, clock_domain, created_frequency);
    if (status != COMTRACE_ANALYSIS_SUCCESS) { comtrace_analysis_document_destroy(&parsed); goto cleanup; }

    for (index = 0U; index < member(root, "sources")->count; ++index) {
        result = parse_source(member(root, "sources")->items[index], &parsed);
        if (result <= 0) break;
    }
    if (result == 1) for (index = 0U; index < member(root, "entities")->count; ++index) {
        result = parse_entity(member(root, "entities")->items[index], &parsed);
        if (result <= 0) break;
    }
    if (result == 1) for (index = 0U; index < member(root, "evidence")->count; ++index) {
        result = parse_evidence(member(root, "evidence")->items[index], &parsed);
        if (result <= 0) break;
    }
    if (result == 1) for (index = 0U; index < member(root, "relationships")->count; ++index) {
        result = parse_relationship(member(root, "relationships")->items[index], &parsed);
        if (result <= 0) break;
    }
    if (result == 1) status = comtrace_analysis_document_validate(&parsed);
    else status = result < 0 ? COMTRACE_ANALYSIS_ALLOCATION_FAILED : COMTRACE_ANALYSIS_INVALID_ARGUMENT;
    if (status == COMTRACE_ANALYSIS_SUCCESS) *document = parsed;
    else comtrace_analysis_document_destroy(&parsed);
    goto cleanup;

cleanup_parsed:
    comtrace_analysis_document_destroy(&parsed);
cleanup:
    node_destroy(root);
    return status;
}

int comtrace_analysis_json_validate_object(const char *json)
{
    JSON_PARSER parser;
    JSON_NODE *root;
    size_t length;
    int valid;
    if (json == NULL) return 0;
    length = strlen(json);
    if (length == 0U || length > JSON_MAX_LENGTH) return 0;
    memset(&parser, 0, sizeof(parser));
    parser.data = (const unsigned char *)json;
    parser.length = length;
    skip_space(&parser);
    root = parse_value(&parser, 0U);
    skip_space(&parser);
    valid = root != NULL && root->type == JSON_OBJECT && parser.position == parser.length;
    node_destroy(root);
    return valid;
}
