#ifndef COMTRACE_ANALYSIS_H
#define COMTRACE_ANALYSIS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define COMTRACE_ANALYSIS_SCHEMA_ID "comtrace.analysis"
#define COMTRACE_ANALYSIS_SCHEMA_VERSION 1U

typedef struct {
    const char *source_id;
    const char *kind;
    const char *locator;
} COMTRACE_ANALYSIS_SOURCE_INPUT;

typedef struct {
    const char *key;
    const char *value;
} COMTRACE_ANALYSIS_PROPERTY_INPUT;

typedef struct {
    char *key;
    char *value;
} COMTRACE_ANALYSIS_PROPERTY;

typedef struct {
    const char *entity_id;
    const char *type;
    const char *const *evidence_ids;
    size_t evidence_count;
} COMTRACE_ANALYSIS_ENTITY_INPUT;

typedef struct {
    const char *source_id;
} COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT;

typedef struct {
    int has_record_index;
    unsigned long long record_index;
    int has_byte_offset;
    unsigned long long byte_offset;
    int has_byte_length;
    unsigned long long byte_length;
    const char *provider_id;
    int has_event_id;
    unsigned int event_id;
    int has_event_version;
    unsigned int event_version;
    const char *field_path;
    int has_timestamp;
    long long timestamp_value;
    const char *timestamp_clock_domain;
    int has_timestamp_frequency;
    long long timestamp_frequency;
    const char *raw_value;
} COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT;

typedef struct {
    const char *evidence_id;
    const char *kind;
    const COMTRACE_ANALYSIS_SOURCE_REFERENCE_INPUT *source_references;
    size_t source_reference_count;
} COMTRACE_ANALYSIS_EVIDENCE_INPUT;

typedef struct {
    const char *observed_value;
    const char *decoder_name;
    const char *decoder_version;
    const char *notes;
} COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT;

typedef struct {
    const char *relationship_id;
    const char *source_entity_id;
    const char *target_entity_id;
    const char *type;
    const char *state;
    const char *confidence;
    const char *const *evidence_ids;
    size_t evidence_count;
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *attributes;
    size_t attribute_count;
} COMTRACE_ANALYSIS_RELATIONSHIP_INPUT;

typedef struct {
    char *source_id;
    char *kind;
    char *locator;
    char *content_hash_algorithm;
    char *content_hash_value;
    char *architecture;
    COMTRACE_ANALYSIS_PROPERTY *metadata;
    size_t metadata_count;
} COMTRACE_ANALYSIS_SOURCE;

typedef struct {
    const char *content_hash_algorithm;
    const char *content_hash_value;
    const char *architecture;
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *metadata;
    size_t metadata_count;
} COMTRACE_ANALYSIS_SOURCE_DETAILS;

typedef struct {
    char *entity_id;
    char *type;
    char **evidence_ids;
    size_t evidence_count;
    COMTRACE_ANALYSIS_PROPERTY *identity;
    size_t identity_count;
    COMTRACE_ANALYSIS_PROPERTY *attributes;
    size_t attribute_count;
} COMTRACE_ANALYSIS_ENTITY;

typedef struct {
    char *source_id;
    int has_record_index;
    unsigned long long record_index;
    int has_byte_offset;
    unsigned long long byte_offset;
    int has_byte_length;
    unsigned long long byte_length;
    char *provider_id;
    int has_event_id;
    unsigned int event_id;
    int has_event_version;
    unsigned int event_version;
    char *field_path;
    int has_timestamp;
    long long timestamp_value;
    char *timestamp_clock_domain;
    int has_timestamp_frequency;
    long long timestamp_frequency;
    char *raw_value;
} COMTRACE_ANALYSIS_SOURCE_REFERENCE;

typedef struct {
    char *evidence_id;
    char *kind;
    COMTRACE_ANALYSIS_SOURCE_REFERENCE *source_references;
    size_t source_reference_count;
    char *observed_value;
    char *decoder_name;
    char *decoder_version;
    char *notes;
} COMTRACE_ANALYSIS_EVIDENCE;

typedef struct {
    char *relationship_id;
    char *source_entity_id;
    char *target_entity_id;
    char *type;
    char *state;
    char *confidence;
    char **evidence_ids;
    size_t evidence_count;
    COMTRACE_ANALYSIS_PROPERTY *attributes;
    size_t attribute_count;
} COMTRACE_ANALYSIS_RELATIONSHIP;

typedef struct {
    char *document_id;
    char *created_at_clock_domain;
    long long created_at_value;
    long long created_at_frequency;
    int has_created_at_frequency;
    int has_metadata;
    char *extensions_json;
    COMTRACE_ANALYSIS_SOURCE *sources;
    size_t source_count;
    size_t source_capacity;
    COMTRACE_ANALYSIS_ENTITY *entities;
    size_t entity_count;
    size_t entity_capacity;
    COMTRACE_ANALYSIS_EVIDENCE *evidence;
    size_t evidence_count;
    size_t evidence_capacity;
    COMTRACE_ANALYSIS_RELATIONSHIP *relationships;
    size_t relationship_count;
    size_t relationship_capacity;
} COMTRACE_ANALYSIS_DOCUMENT;

typedef enum {
    COMTRACE_ANALYSIS_SUCCESS = 0,
    COMTRACE_ANALYSIS_INVALID_ARGUMENT,
    COMTRACE_ANALYSIS_ALLOCATION_FAILED,
    COMTRACE_ANALYSIS_DUPLICATE_ID,
    COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE
} COMTRACE_ANALYSIS_STATUS;

void comtrace_analysis_document_init(COMTRACE_ANALYSIS_DOCUMENT *document);
void comtrace_analysis_document_destroy(COMTRACE_ANALYSIS_DOCUMENT *document);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_set_metadata(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *document_id,
    long long created_at_value,
    const char *clock_domain
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_set_metadata_ex(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *document_id,
    long long created_at_value,
    const char *clock_domain,
    long long created_at_frequency
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_to_json(
    const COMTRACE_ANALYSIS_DOCUMENT *document,
    char **json_out,
    size_t *length_out
);

void comtrace_analysis_json_free(char *json);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_from_json(
    const char *json,
    size_t length,
    COMTRACE_ANALYSIS_DOCUMENT *document
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_source(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_SOURCE_INPUT *source
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_set_source_details(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const char *source_id,
    const COMTRACE_ANALYSIS_SOURCE_DETAILS *details
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_entity(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_ENTITY_INPUT *entity
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_entity_full(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_ENTITY_INPUT *entity,
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *identity,
    size_t identity_count,
    const COMTRACE_ANALYSIS_PROPERTY_INPUT *attributes,
    size_t attribute_count
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_evidence(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_EVIDENCE_INPUT *evidence
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_evidence_ex(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_EVIDENCE_INPUT *evidence,
    const COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT *reference_details
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_evidence_full(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_EVIDENCE_INPUT *evidence,
    const COMTRACE_ANALYSIS_SOURCE_REFERENCE_DETAILS_INPUT *reference_details,
    const COMTRACE_ANALYSIS_EVIDENCE_DETAILS_INPUT *evidence_details
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_add_relationship(
    COMTRACE_ANALYSIS_DOCUMENT *document,
    const COMTRACE_ANALYSIS_RELATIONSHIP_INPUT *relationship
);

COMTRACE_ANALYSIS_STATUS comtrace_analysis_document_validate(
    const COMTRACE_ANALYSIS_DOCUMENT *document
);

#ifdef __cplusplus
}
#endif

#endif
