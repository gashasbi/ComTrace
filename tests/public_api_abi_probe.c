#include <comtrace_analysis.h>
#include <comtrace_lifetime.h>
#include <comtrace_dde.h>

#include <stddef.h>
#include <stdio.h>

#if defined(_MSC_VER)
#define COMTRACE_ALIGNOF(type) __alignof(type)
#else
#define COMTRACE_ALIGNOF(type) _Alignof(type)
#endif

typedef struct {
    const char *name;
    size_t offset;
    size_t size;
} ABI_FIELD_LAYOUT;

static void write_type(
    const char *name,
    size_t size,
    size_t alignment,
    const ABI_FIELD_LAYOUT *fields,
    size_t field_count,
    int first
)
{
    size_t index;

    printf("%s\"%s\":{\"size\":%zu,\"alignment\":%zu,\"fields\":[",
        first ? "" : ",", name, size, alignment);
    for (index = 0U; index < field_count; ++index) {
        printf("%s{\"name\":\"%s\",\"offset\":%zu,\"size\":%zu}",
            index == 0U ? "" : ",",
            fields[index].name,
            fields[index].offset,
            fields[index].size);
    }
    printf("]}");
}

#define ABI_FIELD(type, field) \
    { #field, offsetof(type, field), sizeof(((type *)0)->field) }

#define ABI_LAYOUT(type, first, ...) \
    do { \
        const ABI_FIELD_LAYOUT fields[] = { __VA_ARGS__ }; \
        write_type(#type, sizeof(type), COMTRACE_ALIGNOF(type), \
            fields, sizeof(fields) / sizeof(fields[0]), first); \
    } while (0)

typedef void (*ABI_GENERIC_FUNCTION)(void);

typedef struct {
    const char *name;
    ABI_GENERIC_FUNCTION address;
} ABI_PUBLIC_FUNCTION_REFERENCE;

#define ABI_PUBLIC_FUNCTION(function_name) \
    { #function_name, (ABI_GENERIC_FUNCTION)function_name }

static const ABI_PUBLIC_FUNCTION_REFERENCE public_functions[] = {
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_init),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_destroy),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_set_metadata),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_set_metadata_ex),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_to_json),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_json_free),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_from_json),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_add_source),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_set_source_details),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_add_entity),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_add_entity_full),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_add_evidence),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_add_evidence_ex),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_add_evidence_full),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_add_relationship),
    ABI_PUBLIC_FUNCTION(comtrace_analysis_document_validate),
    ABI_PUBLIC_FUNCTION(comtrace_lifetime_initialize),
    ABI_PUBLIC_FUNCTION(comtrace_lifetime_shutdown),
    ABI_PUBLIC_FUNCTION(comtrace_lifetime_object_created),
    ABI_PUBLIC_FUNCTION(comtrace_lifetime_add_ref),
    ABI_PUBLIC_FUNCTION(comtrace_lifetime_release),
    ABI_PUBLIC_FUNCTION(comtrace_lifetime_object_destroyed),
    ABI_PUBLIC_FUNCTION(comtrace_lifetime_bind_native_identity),
    ABI_PUBLIC_FUNCTION(comtrace_dde_initialize),
    ABI_PUBLIC_FUNCTION(comtrace_dde_shutdown),
    ABI_PUBLIC_FUNCTION(comtrace_dde_conversation_opened),
    ABI_PUBLIC_FUNCTION(comtrace_dde_conversation_closed),
    ABI_PUBLIC_FUNCTION(comtrace_dde_transaction_started),
    ABI_PUBLIC_FUNCTION(comtrace_dde_transaction_completed),
    ABI_PUBLIC_FUNCTION(comtrace_dde_transaction_completed_ex),
    ABI_PUBLIC_FUNCTION(comtrace_dde_callback_received)
};

#undef ABI_PUBLIC_FUNCTION

static int verify_public_function_symbols(void)
{
    size_t index;

    for (index = 0U; index < sizeof(public_functions) / sizeof(public_functions[0]); ++index) {
        ABI_GENERIC_FUNCTION volatile address = public_functions[index].address;
        if (address == NULL) {
            return 0;
        }
    }

    return 1;
}

static void write_public_functions(void)
{
    size_t index;

    printf("[");
    for (index = 0U; index < sizeof(public_functions) / sizeof(public_functions[0]); ++index) {
        printf("%s\"%s\"", index == 0U ? "" : ",", public_functions[index].name);
    }
    printf("]");
}

int main(void)
{
    if (!verify_public_function_symbols()) {
        fputs("A public API function symbol is unresolved.\n", stderr);
        return 1;
    }

    printf("{\"manifest_format\":1,\"target\":{");
    printf("\"architecture\":\"%s\",", sizeof(void *) == 8U ? "x64" : "x86");
    printf("\"pointer_size\":%zu,\"size_t_size\":%zu,\"long_size\":%zu,",
        sizeof(void *), sizeof(size_t), sizeof(long));
    printf("\"guid_size\":%zu},\"analysis_schema\":{",
        sizeof(GUID));
    printf("\"id\":\"%s\",\"version\":%u},",
        COMTRACE_ANALYSIS_SCHEMA_ID,
        (unsigned int)COMTRACE_ANALYSIS_SCHEMA_VERSION);
    printf("\"analysis_status\":{\"size\":%zu,\"alignment\":%zu,\"values\":{",
        sizeof(COMTRACE_ANALYSIS_STATUS),
        COMTRACE_ALIGNOF(COMTRACE_ANALYSIS_STATUS));
    printf("\"COMTRACE_ANALYSIS_SUCCESS\":%u,",
        (unsigned int)COMTRACE_ANALYSIS_SUCCESS);
    printf("\"COMTRACE_ANALYSIS_INVALID_ARGUMENT\":%u,",
        (unsigned int)COMTRACE_ANALYSIS_INVALID_ARGUMENT);
    printf("\"COMTRACE_ANALYSIS_ALLOCATION_FAILED\":%u,",
        (unsigned int)COMTRACE_ANALYSIS_ALLOCATION_FAILED);
    printf("\"COMTRACE_ANALYSIS_DUPLICATE_ID\":%u,",
        (unsigned int)COMTRACE_ANALYSIS_DUPLICATE_ID);
    printf("\"COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE\":%u}},",
        (unsigned int)COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE);
    printf("\"types\":{");

    ABI_LAYOUT(COMTRACE_ANALYSIS_SOURCE_INPUT, 1,
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_INPUT, source_id),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_INPUT, kind),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_INPUT, locator));
    ABI_LAYOUT(COMTRACE_ANALYSIS_PROPERTY_INPUT, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_PROPERTY_INPUT, key),
        ABI_FIELD(COMTRACE_ANALYSIS_PROPERTY_INPUT, value));
    ABI_LAYOUT(COMTRACE_ANALYSIS_PROPERTY, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_PROPERTY, key),
        ABI_FIELD(COMTRACE_ANALYSIS_PROPERTY, value));
    ABI_LAYOUT(COMTRACE_ANALYSIS_ENTITY_INPUT, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY_INPUT, entity_id),
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY_INPUT, type),
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY_INPUT, evidence_ids),
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY_INPUT, evidence_count));
    ABI_LAYOUT(COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT, source_id));
    ABI_LAYOUT(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, has_record_index),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, record_index),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, has_byte_offset),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, byte_offset),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, has_byte_length),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, byte_length),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, provider_id),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, has_event_id),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, event_id),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, has_event_version),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, event_version),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, field_path),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, has_timestamp),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, timestamp_value),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, timestamp_clock_domain),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, has_timestamp_frequency),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, timestamp_frequency),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT, raw_value));
    ABI_LAYOUT(COMTRACE_ANALYSIS_EVIDENCE_INPUT, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE_INPUT, evidence_id),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE_INPUT, kind),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE_INPUT, source_references),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE_INPUT, source_reference_count));
    ABI_LAYOUT(COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT, observed_value),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT, decoder_name),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT, decoder_version),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT, notes));
    ABI_LAYOUT(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, relationship_id),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, source_entity_id),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, target_entity_id),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, type),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, state),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, confidence),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, evidence_ids),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, evidence_count),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, attributes),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP_INPUT, attribute_count));
    ABI_LAYOUT(COMTRACE_ANALYSIS_SOURCE, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE, source_id),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE, kind),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE, locator),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE, content_hash_algorithm),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE, content_hash_value),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE, architecture),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE, metadata),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE, metadata_count));
    ABI_LAYOUT(COMTRACE_ANALYSIS_SOURCE_DETAILS, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_DETAILS, content_hash_algorithm),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_DETAILS, content_hash_value),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_DETAILS, architecture),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_DETAILS, metadata),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_DETAILS, metadata_count));
    ABI_LAYOUT(COMTRACE_ANALYSIS_ENTITY, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY, entity_id),
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY, type),
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY, evidence_ids),
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY, evidence_count),
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY, identity),
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY, identity_count),
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY, attributes),
        ABI_FIELD(COMTRACE_ANALYSIS_ENTITY, attribute_count));
    ABI_LAYOUT(COMTRACE_ANALYSIS_SOURCE_REFERENCE, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, source_id),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, has_record_index),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, record_index),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, has_byte_offset),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, byte_offset),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, has_byte_length),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, byte_length),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, provider_id),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, has_event_id),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, event_id),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, has_event_version),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, event_version),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, field_path),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, has_timestamp),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, timestamp_value),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, timestamp_clock_domain),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, has_timestamp_frequency),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, timestamp_frequency),
        ABI_FIELD(COMTRACE_ANALYSIS_SOURCE_REFERENCE, raw_value));
    ABI_LAYOUT(COMTRACE_ANALYSIS_EVIDENCE, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE, evidence_id),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE, kind),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE, source_references),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE, source_reference_count),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE, observed_value),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE, decoder_name),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE, decoder_version),
        ABI_FIELD(COMTRACE_ANALYSIS_EVIDENCE, notes));
    ABI_LAYOUT(COMTRACE_ANALYSIS_RELATIONSHIP, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP, relationship_id),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP, source_entity_id),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP, target_entity_id),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP, type),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP, state),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP, confidence),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP, evidence_ids),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP, evidence_count),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP, attributes),
        ABI_FIELD(COMTRACE_ANALYSIS_RELATIONSHIP, attribute_count));
    ABI_LAYOUT(COMTRACE_ANALYSIS_DOCUMENT, 0,
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, document_id),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, created_at_clock_domain),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, created_at_value),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, created_at_frequency),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, has_created_at_frequency),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, has_metadata),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, extensions_json),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, sources),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, source_count),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, source_capacity),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, entities),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, entity_count),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, entity_capacity),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, evidence),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, evidence_count),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, evidence_capacity),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, relationships),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, relationship_count),
        ABI_FIELD(COMTRACE_ANALYSIS_DOCUMENT, relationship_capacity));
    printf("},\"public_functions\":");
    write_public_functions();
    printf("}\n");
    return 0;
}
