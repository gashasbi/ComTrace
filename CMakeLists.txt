cmake_minimum_required(VERSION 3.21)

cmake_policy(SET CMP0091 NEW)

project(ComTrace VERSION 0.5.0 LANGUAGES C RC)

set(COMTRACE_GENERATED_INCLUDE_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${COMTRACE_GENERATED_INCLUDE_DIR}")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/comtrace_version.h.in"
    "${COMTRACE_GENERATED_INCLUDE_DIR}/comtrace_version.h"
    @ONLY
)

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/schemas/comtrace.analysis.v1.schema.json" COMTRACE_ANALYSIS_SCHEMA_JSON)
string(JSON COMTRACE_ANALYSIS_SCHEMA_ID ERROR_VARIABLE COMTRACE_ANALYSIS_SCHEMA_ERROR GET "${COMTRACE_ANALYSIS_SCHEMA_JSON}" properties schema_id const)
if(COMTRACE_ANALYSIS_SCHEMA_ERROR OR NOT COMTRACE_ANALYSIS_SCHEMA_ID STREQUAL "comtrace.analysis")
    message(FATAL_ERROR "The ComTrace analysis model schema is missing or invalid.")
endif()
string(JSON COMTRACE_ANALYSIS_SCHEMA_VERSION ERROR_VARIABLE COMTRACE_ANALYSIS_SCHEMA_VERSION_ERROR GET "${COMTRACE_ANALYSIS_SCHEMA_JSON}" properties schema_version const)
if(COMTRACE_ANALYSIS_SCHEMA_VERSION_ERROR OR NOT COMTRACE_ANALYSIS_SCHEMA_VERSION STREQUAL "1")
    message(FATAL_ERROR "The ComTrace analysis model schema version is invalid.")
endif()

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/schemas/comtrace.com_registry.v1.schema.json" COMTRACE_COM_REGISTRY_SCHEMA_JSON)
string(JSON COMTRACE_COM_REGISTRY_SCHEMA_ID ERROR_VARIABLE COMTRACE_COM_REGISTRY_SCHEMA_ERROR GET "${COMTRACE_COM_REGISTRY_SCHEMA_JSON}" properties schema_id const)
if(COMTRACE_COM_REGISTRY_SCHEMA_ERROR OR NOT COMTRACE_COM_REGISTRY_SCHEMA_ID STREQUAL "comtrace.com_registry")
    message(FATAL_ERROR "The ComTrace COM registry schema is missing or invalid.")
endif()
string(JSON COMTRACE_COM_REGISTRY_SCHEMA_VERSION ERROR_VARIABLE COMTRACE_COM_REGISTRY_SCHEMA_VERSION_ERROR GET "${COMTRACE_COM_REGISTRY_SCHEMA_JSON}" properties schema_version const)
if(COMTRACE_COM_REGISTRY_SCHEMA_VERSION_ERROR OR NOT COMTRACE_COM_REGISTRY_SCHEMA_VERSION STREQUAL "1")
    message(FATAL_ERROR "The ComTrace COM registry schema version is invalid.")
endif()

set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

function(comtrace_apply_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
endfunction()

add_library(ComTraceEtw STATIC
    src/etl_decoder.c
    src/etl_property_format.c
    src/etl_value.c
    src/event_record.c
    src/event_catalog.c
    src/com_event.c
    src/ole_event.c
    src/dde_event.c
    src/com_identity.c
)
target_include_directories(ComTraceEtw PUBLIC src)
target_link_libraries(ComTraceEtw PUBLIC Tdh Advapi32)
comtrace_apply_warnings(ComTraceEtw)

add_library(ComTraceArchiveIO STATIC
    src/archive_reader.c
    src/archive_checksum.c
)
target_include_directories(ComTraceArchiveIO PUBLIC src)
target_link_libraries(ComTraceArchiveIO PUBLIC Advapi32)
comtrace_apply_warnings(ComTraceArchiveIO)

add_library(ComTraceDataModel STATIC src/analysis_document.c src/analysis_json.c src/analysis_json_parse.c)
target_include_directories(ComTraceDataModel PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
set_target_properties(ComTraceDataModel PROPERTIES EXPORT_NAME DataModel)
comtrace_apply_warnings(ComTraceDataModel)

add_library(ComTraceAnalysis STATIC
    src/com_lifetime_analysis.c
    src/analysis_adapters.c
    src/analysis_pe_runtime_link.c
    src/process_lifecycle.c
    src/image_lifecycle.c
    src/com_timeline.c
    src/relationship_graph.c
    src/protocol_graph.c
    src/ole_timeline.c
    src/rpc_timeline.c
    src/rpc_endpoint.c
    src/dde_timeline.c
    src/object_identity_compare.c
    src/trace_compare.c
    src/pe_inspect.c
    src/pe_metadata.c
)
target_include_directories(ComTraceAnalysis PUBLIC src)
target_link_libraries(ComTraceAnalysis PUBLIC ComTraceEtw ComTraceArchiveIO ComTraceDataModel)
comtrace_apply_warnings(ComTraceAnalysis)

add_library(ComTraceInspection STATIC
    src/etl_inspect.c
    src/etl_timeline.c
    src/etl_lifecycle.c
    src/etl_event_report.c
    src/etl_lifetime.c
    src/etl_analysis_export.c
    src/etl_inspect_internal.h
    src/etl_search_filter.c
    src/etl_property_print.c
    src/etl_graph_report.c
    src/etl_clock.c
)
target_include_directories(ComTraceInspection PUBLIC src)
target_link_libraries(ComTraceInspection PUBLIC ComTraceAnalysis ComTraceEtw Ws2_32)
comtrace_apply_warnings(ComTraceInspection)

add_library(ComTraceCapture STATIC
    src/etw_capture.c
)
target_include_directories(ComTraceCapture PUBLIC src PRIVATE "${COMTRACE_GENERATED_INCLUDE_DIR}")
target_link_libraries(ComTraceCapture PUBLIC Advapi32)
comtrace_apply_warnings(ComTraceCapture)

add_library(ComTraceComRegistry STATIC src/com_registry_catalog.c)
target_include_directories(ComTraceComRegistry PUBLIC src)
target_link_libraries(ComTraceComRegistry PUBLIC Advapi32 Ole32)
comtrace_apply_warnings(ComTraceComRegistry)

add_library(ComTraceLifetimeInstrumentation STATIC
    src/com_lifetime.c
)
target_include_directories(ComTraceLifetimeInstrumentation PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(ComTraceLifetimeInstrumentation PUBLIC Advapi32 Ole32)
set_target_properties(ComTraceLifetimeInstrumentation PROPERTIES EXPORT_NAME LifetimeInstrumentation)
comtrace_apply_warnings(ComTraceLifetimeInstrumentation)

add_library(ComTraceDdeInstrumentation STATIC
    src/dde_instrumentation.c
)
target_include_directories(ComTraceDdeInstrumentation PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(ComTraceDdeInstrumentation PUBLIC Advapi32)
set_target_properties(ComTraceDdeInstrumentation PROPERTIES EXPORT_NAME DdeInstrumentation)
comtrace_apply_warnings(ComTraceDdeInstrumentation)

add_executable(ComTraceComLifetimeFixture tests/com_lifetime_fixture.c)
target_link_libraries(ComTraceComLifetimeFixture PRIVATE ComTraceLifetimeInstrumentation)
comtrace_apply_warnings(ComTraceComLifetimeFixture)

add_library(ComTraceComServerFixture SHARED
    tests/com_server_fixture_dll.c
    tests/com_server_fixture.def
)
target_include_directories(ComTraceComServerFixture PRIVATE include tests)
target_link_libraries(ComTraceComServerFixture PRIVATE ComTraceLifetimeInstrumentation Ole32)
comtrace_apply_warnings(ComTraceComServerFixture)

add_executable(ComTraceComServerClient tests/com_server_fixture_client.c)
target_include_directories(ComTraceComServerClient PRIVATE tests)
target_link_libraries(ComTraceComServerClient PRIVATE Ole32 Advapi32)
comtrace_apply_warnings(ComTraceComServerClient)

add_executable(ComTrace src/main.c)
target_include_directories(ComTrace PRIVATE src "${COMTRACE_GENERATED_INCLUDE_DIR}")
target_link_libraries(ComTrace PRIVATE ComTraceInspection ComTraceCapture ComTraceComRegistry ComTraceAnalysis ComTraceDataModel)
comtrace_apply_warnings(ComTrace)

add_executable(ComTraceArchive
    src/archive_main.c
    src/etl_clock.c
    src/etl_archive.c
    src/archive_writer.c
)
target_include_directories(ComTraceArchive PRIVATE src "${COMTRACE_GENERATED_INCLUDE_DIR}")
target_link_libraries(ComTraceArchive PRIVATE ComTraceArchiveIO ComTraceAnalysis Advapi32)
comtrace_apply_warnings(ComTraceArchive)

if(MINGW)
    target_link_options(ComTrace PRIVATE -municode)
    target_link_options(ComTraceArchive PRIVATE -municode)
endif()

include(CTest)

if(BUILD_TESTING)
    file(GLOB COMTRACE_WINDOWS_SDK_BIN_DIRS "C:/Program Files (x86)/Windows Kits/10/bin/*/x64")
    list(SORT COMTRACE_WINDOWS_SDK_BIN_DIRS COMPARE NATURAL ORDER DESCENDING)
    find_program(COMTRACE_MC_EXECUTABLE mc.exe HINTS ${COMTRACE_WINDOWS_SDK_BIN_DIRS})
    if(NOT COMTRACE_MC_EXECUTABLE)
        message(FATAL_ERROR "Message Compiler mc.exe was not found.")
    endif()

    add_executable(ComTraceComEventTests
        tests/test_com_event.c
        src/com_event.c
    )

    target_include_directories(ComTraceComEventTests PRIVATE src)

    if(MSVC)
        target_compile_options(ComTraceComEventTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceComEventTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_com_event COMMAND ComTraceComEventTests)

    add_executable(ComTraceComLifetimeAnalysisTests
        tests/test_com_lifetime_analysis.c
        src/com_lifetime_analysis.c
    )
    target_include_directories(ComTraceComLifetimeAnalysisTests PRIVATE src)

    if(MSVC)
        target_compile_options(ComTraceComLifetimeAnalysisTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceComLifetimeAnalysisTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_com_lifetime_analysis COMMAND ComTraceComLifetimeAnalysisTests)


    add_test(
        NAME comtrace_com_lifetime_capture
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DFIXTURE_EXE=$<TARGET_FILE:ComTraceComLifetimeFixture>"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/com-lifetime-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/com_lifetime_case.cmake"
    )
    set_tests_properties(comtrace_com_lifetime_capture PROPERTIES RUN_SERIAL TRUE)

    add_test(
        NAME comtrace_com_server_activation
        COMMAND cmake
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DCLIENT_EXE=$<TARGET_FILE:ComTraceComServerClient>"
            "-DSERVER_DLL=$<TARGET_FILE:ComTraceComServerFixture>"
            "-DCOMTRACE_ARCHIVE_EXE=$<TARGET_FILE:ComTraceArchive>"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/com-server-activation-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/com_server_activation_case.cmake"
    )
    set_tests_properties(comtrace_com_server_activation PROPERTIES RUN_SERIAL TRUE)

    add_test(
        NAME comtrace_lifetime_compare
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DFIXTURE_EXE=$<TARGET_FILE:ComTraceComLifetimeFixture>"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/com-lifetime-compare-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/com_lifetime_compare_case.cmake"
    )
    set_tests_properties(comtrace_lifetime_compare PROPERTIES RUN_SERIAL TRUE)

    add_executable(ComTraceTimelineTests
        tests/test_com_timeline.c
        src/com_timeline.c
    )
    target_include_directories(ComTraceTimelineTests PRIVATE src)

    if(MSVC)
        target_compile_options(ComTraceTimelineTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceTimelineTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_timeline COMMAND ComTraceTimelineTests)

    add_executable(ComTraceRelationshipGraphTests
        tests/test_relationship_graph.c
        src/relationship_graph.c
        src/process_lifecycle.c
        src/com_identity.c
        src/etl_decoder.c
        src/etl_property_format.c
        src/etl_value.c
    )
    target_include_directories(ComTraceRelationshipGraphTests PRIVATE src)
    target_compile_definitions(ComTraceRelationshipGraphTests PRIVATE COMTRACE_RELATIONSHIP_GRAPH_TESTING)
    target_link_libraries(ComTraceRelationshipGraphTests PRIVATE Tdh Advapi32)

    if(MSVC)
        target_compile_options(ComTraceRelationshipGraphTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceRelationshipGraphTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_relationship_graph COMMAND ComTraceRelationshipGraphTests)

    add_executable(ComTraceProtocolGraphTests
        tests/test_protocol_graph.c
        src/protocol_graph.c
        src/relationship_graph.c
        src/rpc_timeline.c
        src/dde_timeline.c
        src/process_lifecycle.c
        src/com_identity.c
        src/etl_decoder.c
        src/etl_property_format.c
        src/etl_value.c
    )
    target_include_directories(ComTraceProtocolGraphTests PRIVATE src)
    target_compile_definitions(ComTraceProtocolGraphTests PRIVATE COMTRACE_RELATIONSHIP_GRAPH_TESTING)
    target_link_libraries(ComTraceProtocolGraphTests PRIVATE Tdh Advapi32)
    if(MSVC)
        target_compile_options(ComTraceProtocolGraphTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceProtocolGraphTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(NAME comtrace_protocol_graph COMMAND ComTraceProtocolGraphTests)


    add_executable(ComTraceObjectIdentityCompareTests
        tests/test_object_identity_compare.c
        src/object_identity_compare.c
        src/relationship_graph.c
        src/process_lifecycle.c
        src/com_identity.c
        src/etl_decoder.c
        src/etl_property_format.c
        src/etl_value.c
    )
    target_include_directories(ComTraceObjectIdentityCompareTests PRIVATE src)
    target_link_libraries(ComTraceObjectIdentityCompareTests PRIVATE Tdh Advapi32)

    if(MSVC)
        target_compile_options(ComTraceObjectIdentityCompareTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceObjectIdentityCompareTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_object_identity_compare COMMAND ComTraceObjectIdentityCompareTests)

    add_executable(ComTraceOleTimelineTests
        tests/test_ole_timeline.c
        src/ole_timeline.c
    )
    target_include_directories(ComTraceOleTimelineTests PRIVATE src)

    if(MSVC)
        target_compile_options(ComTraceOleTimelineTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceOleTimelineTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_ole_timeline COMMAND ComTraceOleTimelineTests)

    add_executable(ComTraceRpcTimelineTests
        tests/test_rpc_timeline.c
        src/rpc_timeline.c
        src/com_timeline.c
    )
    target_include_directories(ComTraceRpcTimelineTests PRIVATE src)

    if(MSVC)
        target_compile_options(ComTraceRpcTimelineTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceRpcTimelineTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_rpc_timeline COMMAND ComTraceRpcTimelineTests)

    add_executable(ComTraceRpcEndpointTests
        tests/test_rpc_endpoint.c
        src/rpc_endpoint.c
    )
    target_include_directories(ComTraceRpcEndpointTests PRIVATE src)
    if(MSVC)
        target_compile_options(ComTraceRpcEndpointTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceRpcEndpointTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(NAME comtrace_rpc_endpoint COMMAND ComTraceRpcEndpointTests)

    add_executable(ComTraceDdeTimelineTests
        tests/test_dde_timeline.c
        src/dde_timeline.c
    )
    target_include_directories(ComTraceDdeTimelineTests PRIVATE src)
    if(MSVC)
        target_compile_options(ComTraceDdeTimelineTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceDdeTimelineTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(NAME comtrace_dde_timeline COMMAND ComTraceDdeTimelineTests)

    add_executable(ComTraceDdeEventTests
        tests/test_dde_event.c
        src/dde_event.c
    )
    target_include_directories(ComTraceDdeEventTests PRIVATE src)
    if(MSVC)
        target_compile_options(ComTraceDdeEventTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceDdeEventTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(NAME comtrace_dde_event COMMAND ComTraceDdeEventTests)

    add_executable(ComTraceDdeInstrumentationFixture
        tests/dde_instrumentation_fixture.c
    )
    target_link_libraries(ComTraceDdeInstrumentationFixture PRIVATE ComTraceDdeInstrumentation)
    if(MSVC)
        target_compile_options(ComTraceDdeInstrumentationFixture PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceDdeInstrumentationFixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(
        NAME comtrace_dde_instrumentation
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DFIXTURE_EXE=$<TARGET_FILE:ComTraceDdeInstrumentationFixture>"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/dde-instrumentation-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/dde_instrumentation_case.cmake"
    )
    set_tests_properties(comtrace_dde_instrumentation PROPERTIES RUN_SERIAL TRUE)

    add_executable(ComTracePublicApiAbiProbe tests/public_api_abi_probe.c)
    target_include_directories(ComTracePublicApiAbiProbe PRIVATE include)
    target_link_libraries(ComTracePublicApiAbiProbe PRIVATE
        ComTraceDataModel
        ComTraceLifetimeInstrumentation
        ComTraceDdeInstrumentation
    )
    comtrace_apply_warnings(ComTracePublicApiAbiProbe)
    add_test(NAME comtrace_public_api_abi_probe COMMAND ComTracePublicApiAbiProbe)

    find_program(COMTRACE_POWERSHELL_EXECUTABLE NAMES pwsh powershell)
    if(COMTRACE_POWERSHELL_EXECUTABLE)
        add_test(
            NAME comtrace_public_api_abi_export
            COMMAND "${COMTRACE_POWERSHELL_EXECUTABLE}"
                -NoProfile
                -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/scripts/export-public-api-abi.ps1"
                -AbiProbeExe "$<TARGET_FILE:ComTracePublicApiAbiProbe>"
                -OutputPath "${CMAKE_CURRENT_BINARY_DIR}/public-api-abi-candidate-$<CONFIG>.json"
        )
        add_test(
            NAME comtrace_public_api_abi_comparator
            COMMAND "${COMTRACE_POWERSHELL_EXECUTABLE}"
                -NoProfile
                -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_SOURCE_DIR}/scripts/compare-public-api-abi.ps1"
                -SelfTest
        )
    endif()

    add_test(
        NAME comtrace_etl_golden_manifest
        COMMAND "${CMAKE_COMMAND}"
            "-DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/etl_golden_manifest_case.cmake"
    )

    add_executable(ComTracePeTests tests/test_pe_inspect.c)
    target_link_libraries(ComTracePeTests PRIVATE ComTraceAnalysis)
    comtrace_apply_warnings(ComTracePeTests)
    add_test(NAME comtrace_pe_inspect COMMAND ComTracePeTests)
    add_test(
        NAME comtrace_pe_file_cli
        COMMAND "${CMAKE_COMMAND}"
            "-DPE_TEST_EXE=$<TARGET_FILE:ComTracePeTests>"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/pe-file-cli-tests"
            "-DPE_FIXTURE_MANIFEST=${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/pe/v1/manifest.json"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/pe_file_cli_case.cmake"
    )

    add_executable(ComTraceAnalysisDocumentTests tests/test_analysis_document.c)
    target_link_libraries(ComTraceAnalysisDocumentTests PRIVATE ComTraceDataModel)
    comtrace_apply_warnings(ComTraceAnalysisDocumentTests)
    add_test(NAME comtrace_analysis_document COMMAND ComTraceAnalysisDocumentTests)

    add_executable(ComTraceAnalysisAdapterTests tests/test_analysis_adapters.c)
    target_link_libraries(ComTraceAnalysisAdapterTests PRIVATE ComTraceAnalysis)
    comtrace_apply_warnings(ComTraceAnalysisAdapterTests)
    add_test(NAME comtrace_analysis_adapters COMMAND ComTraceAnalysisAdapterTests)

    add_executable(ComTraceProcessLifecycleTests
        tests/test_process_lifecycle.c
        src/process_lifecycle.c
        src/com_identity.c
        src/etl_decoder.c
        src/etl_property_format.c
        src/etl_value.c
    )
    target_include_directories(ComTraceProcessLifecycleTests PRIVATE src)
    target_compile_definitions(ComTraceProcessLifecycleTests PRIVATE COMTRACE_PROCESS_LIFECYCLE_TESTING)
    target_link_libraries(ComTraceProcessLifecycleTests PRIVATE Tdh Advapi32)

    if(MSVC)
        target_compile_options(ComTraceProcessLifecycleTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceProcessLifecycleTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_process_lifecycle COMMAND ComTraceProcessLifecycleTests)

    add_executable(ComTraceImageLifecycleTests tests/test_image_lifecycle.c)
    target_link_libraries(ComTraceImageLifecycleTests PRIVATE ComTraceAnalysis)
    comtrace_apply_warnings(ComTraceImageLifecycleTests)
    add_test(NAME comtrace_image_lifecycle COMMAND ComTraceImageLifecycleTests)

    add_executable(ComTraceComRegistryCatalogTests
        tests/test_com_registry_catalog.c
        src/com_registry_catalog.c
    )
    target_include_directories(ComTraceComRegistryCatalogTests PRIVATE src)
    target_link_libraries(ComTraceComRegistryCatalogTests PRIVATE Advapi32 Ole32)
    comtrace_apply_warnings(ComTraceComRegistryCatalogTests)
    add_test(NAME comtrace_com_registry_catalog COMMAND ComTraceComRegistryCatalogTests)

    add_executable(ComTraceComIdentityTests
        tests/test_com_identity.c
        src/com_identity.c
        src/etl_decoder.c
        src/etl_property_format.c
        src/etl_value.c
    )
    target_include_directories(ComTraceComIdentityTests PRIVATE src)
    target_link_libraries(ComTraceComIdentityTests PRIVATE Tdh Advapi32)

    if(MSVC)
        target_compile_options(ComTraceComIdentityTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceComIdentityTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_executable(ComTraceOleEventTests
        tests/test_ole_event.c
        src/ole_event.c
    )
    target_include_directories(ComTraceOleEventTests PRIVATE src)
    target_compile_definitions(ComTraceOleEventTests PRIVATE WIN32_LEAN_AND_MEAN)

    if(MSVC)
        target_compile_options(ComTraceOleEventTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceOleEventTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_ole_event COMMAND ComTraceOleEventTests)

    add_executable(ComTraceEtlValueTests
        tests/test_etl_value.c
        src/etl_value.c
    )

    target_include_directories(ComTraceEtlValueTests PRIVATE src)

    if(MSVC)
        target_compile_options(ComTraceEtlValueTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceEtlValueTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_etl_value COMMAND ComTraceEtlValueTests)

    add_executable(ComTraceEtlClockTests
        tests/test_etl_clock.c
        src/etl_clock.c
    )
    target_include_directories(ComTraceEtlClockTests PRIVATE src)
    comtrace_apply_warnings(ComTraceEtlClockTests)
    add_test(NAME comtrace_etl_clock COMMAND ComTraceEtlClockTests)

    add_executable(ComTraceEtlPropertyFormatTests
        tests/test_etl_property_format.c
        src/etl_property_format.c
        src/etl_value.c
    )
    target_include_directories(ComTraceEtlPropertyFormatTests PRIVATE src)
    target_link_libraries(ComTraceEtlPropertyFormatTests PRIVATE Tdh Advapi32)

    if(MSVC)
        target_compile_options(ComTraceEtlPropertyFormatTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceEtlPropertyFormatTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_etl_property_format COMMAND ComTraceEtlPropertyFormatTests)

    add_executable(ComTraceEventRecordTests
        tests/test_event_record.c
        src/event_record.c
    )

    target_include_directories(ComTraceEventRecordTests PRIVATE src)
    target_compile_definitions(ComTraceEventRecordTests PRIVATE COMTRACE_EVENT_RECORD_TESTING)

    if(MSVC)
        target_compile_options(ComTraceEventRecordTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceEventRecordTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_event_record COMMAND ComTraceEventRecordTests)

    add_executable(ComTraceEventCatalogTests
        tests/test_event_catalog.c
        src/event_catalog.c
    )

    target_include_directories(ComTraceEventCatalogTests PRIVATE src)

    if(MSVC)
        target_compile_options(ComTraceEventCatalogTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceEventCatalogTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_event_catalog COMMAND ComTraceEventCatalogTests)

    add_executable(ComTraceArchiveChecksumTests
        tests/test_archive_checksum.c
        src/archive_checksum.c
    )
    target_include_directories(ComTraceArchiveChecksumTests PRIVATE src)

    if(MSVC)
        target_compile_options(ComTraceArchiveChecksumTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceArchiveChecksumTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_archive_checksum COMMAND ComTraceArchiveChecksumTests)

    add_executable(ComTraceArchiveWriterTests
        tests/test_archive_writer.c
        src/archive_writer.c
    )

    target_include_directories(ComTraceArchiveWriterTests PRIVATE src)
    target_compile_definitions(ComTraceArchiveWriterTests PRIVATE COMTRACE_ARCHIVE_WRITER_TESTING)

    if(MSVC)
        target_compile_options(ComTraceArchiveWriterTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceArchiveWriterTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_archive_writer COMMAND ComTraceArchiveWriterTests)

    add_executable(ComTraceArchiveEtlTests
        tests/test_archive_etl.c
        src/etl_archive.c
        src/archive_writer.c
        src/archive_reader.c
    )
    target_include_directories(ComTraceArchiveEtlTests PRIVATE src)
    target_link_libraries(ComTraceArchiveEtlTests PRIVATE Advapi32)
    if(MSVC)
        target_compile_options(ComTraceArchiveEtlTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceArchiveEtlTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(
        NAME comtrace_archive_etl
        COMMAND "${CMAKE_COMMAND}"
            "-DTEST_EXE=$<TARGET_FILE:ComTraceArchiveEtlTests>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/archive_etl_case.cmake"
    )

    add_executable(ComTraceArchiveReaderTests
        tests/test_archive_reader.c
        src/archive_reader.c
        src/archive_writer.c
    )

    target_include_directories(ComTraceArchiveReaderTests PRIVATE src)
    target_link_libraries(ComTraceArchiveReaderTests PRIVATE Advapi32)
    target_compile_definitions(ComTraceArchiveReaderTests PRIVATE COMTRACE_ARCHIVE_READER_TESTING)

    if(MSVC)
        target_compile_options(ComTraceArchiveReaderTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceArchiveReaderTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    add_test(NAME comtrace_archive_reader COMMAND ComTraceArchiveReaderTests)

    add_executable(ComTraceArchiveStressTests
        tests/test_archive_stress.c
        src/archive_writer.c
        src/archive_reader.c
        src/archive_checksum.c
    )
    target_include_directories(ComTraceArchiveStressTests PRIVATE src)
    target_link_libraries(ComTraceArchiveStressTests PRIVATE Psapi)
    if(MSVC)
        target_compile_options(ComTraceArchiveStressTests PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceArchiveStressTests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(NAME comtrace_archive_stress COMMAND ComTraceArchiveStressTests)
    set_tests_properties(comtrace_archive_stress PROPERTIES TIMEOUT 180)

    add_executable(ComTraceArchiveTestFixture tests/archive_cli_fixture.c src/archive_writer.c)
    target_include_directories(ComTraceArchiveTestFixture PRIVATE src)
    target_link_libraries(ComTraceArchiveTestFixture PRIVATE Advapi32)

    if(MSVC)
        target_compile_options(ComTraceArchiveTestFixture PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceArchiveTestFixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()

    foreach(case_name help version no_arguments invalid_arguments missing_input inspect_valid recover_valid)
        add_test(
            NAME comtrace_archive_cli_${case_name}
            COMMAND "${CMAKE_COMMAND}"
                "-DCOMTRACE_ARCHIVE_EXE=$<TARGET_FILE:ComTraceArchive>"
                "-DCOMTRACE_ARCHIVE_FIXTURE_EXE=$<TARGET_FILE:ComTraceArchiveTestFixture>"
                "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/archive-cli-tests"
                "-DCASE=${case_name}"
                "-DEXPECTED_VERSION=${PROJECT_VERSION}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/archive_cli_case.cmake"
        )
    endforeach()
    add_test(
        NAME comtrace_compare_json
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DFIXTURE_EXE=$<TARGET_FILE:ComTraceArchiveTestFixture>"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/compare-json-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/compare_json_case.cmake"
    )
    add_executable(ComTraceArrayFixture tests/array_fixture.c)
    target_link_libraries(ComTraceArrayFixture PRIVATE Advapi32)
    set(COMTRACE_ARRAY_FIXTURE_DIR "${CMAKE_CURRENT_BINARY_DIR}/array-fixture/$<CONFIG>")
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/tests/array_fixture.man" COMTRACE_ARRAY_MANIFEST_CONTENT)
    string(REPLACE "COMTRACE_ARRAY_FIXTURE_PATH" "$<TARGET_FILE:ComTraceArrayFixture>" COMTRACE_ARRAY_MANIFEST_CONTENT "${COMTRACE_ARRAY_MANIFEST_CONTENT}")
    file(GENERATE OUTPUT "${COMTRACE_ARRAY_FIXTURE_DIR}/array_fixture.man" CONTENT "${COMTRACE_ARRAY_MANIFEST_CONTENT}")
    set(COMTRACE_ARRAY_GENERATED_FILES
        "${COMTRACE_ARRAY_FIXTURE_DIR}/array_fixture.h"
        "${COMTRACE_ARRAY_FIXTURE_DIR}/array_fixture.rc"
        "${COMTRACE_ARRAY_FIXTURE_DIR}/array_fixtureTEMP.BIN"
        "${COMTRACE_ARRAY_FIXTURE_DIR}/MSG00001.bin"
    )
    add_custom_command(
        OUTPUT ${COMTRACE_ARRAY_GENERATED_FILES}
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${COMTRACE_ARRAY_FIXTURE_DIR}"
        COMMAND "${COMTRACE_MC_EXECUTABLE}" -um -h "${COMTRACE_ARRAY_FIXTURE_DIR}" -r "${COMTRACE_ARRAY_FIXTURE_DIR}" "${COMTRACE_ARRAY_FIXTURE_DIR}/array_fixture.man"
        DEPENDS "${COMTRACE_ARRAY_FIXTURE_DIR}/array_fixture.man" "${CMAKE_CURRENT_SOURCE_DIR}/tests/array_fixture.man"
        VERBATIM
    )
    target_sources(ComTraceArrayFixture PRIVATE "${COMTRACE_ARRAY_FIXTURE_DIR}/array_fixture.rc" "${COMTRACE_ARRAY_FIXTURE_DIR}/array_fixture.h")
    target_include_directories(ComTraceArrayFixture PRIVATE "${COMTRACE_ARRAY_FIXTURE_DIR}")
    if(MSVC)
        target_compile_options(ComTraceArrayFixture PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceArrayFixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(
        NAME comtrace_inspect_fixed_array
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DFIXTURE_EXE=$<TARGET_FILE:ComTraceArrayFixture>"
            "-DMANIFEST_FILE=${COMTRACE_ARRAY_FIXTURE_DIR}/array_fixture.man"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/array-cli-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/array_cli_case.cmake"
    )
    set_tests_properties(comtrace_inspect_fixed_array PROPERTIES RUN_SERIAL TRUE)
    add_executable(ComTraceStructFixture tests/struct_fixture.c)
    target_link_libraries(ComTraceStructFixture PRIVATE Advapi32)
    set(COMTRACE_STRUCT_FIXTURE_DIR "${CMAKE_CURRENT_BINARY_DIR}/struct-fixture/$<CONFIG>")
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/tests/struct_fixture.man" COMTRACE_STRUCT_MANIFEST_CONTENT)
    string(REPLACE "COMTRACE_STRUCT_FIXTURE_PATH" "$<TARGET_FILE:ComTraceStructFixture>" COMTRACE_STRUCT_MANIFEST_CONTENT "${COMTRACE_STRUCT_MANIFEST_CONTENT}")
    file(GENERATE OUTPUT "${COMTRACE_STRUCT_FIXTURE_DIR}/struct_fixture.man" CONTENT "${COMTRACE_STRUCT_MANIFEST_CONTENT}")
    set(COMTRACE_STRUCT_GENERATED_FILES
        "${COMTRACE_STRUCT_FIXTURE_DIR}/struct_fixture.h"
        "${COMTRACE_STRUCT_FIXTURE_DIR}/struct_fixture.rc"
        "${COMTRACE_STRUCT_FIXTURE_DIR}/struct_fixtureTEMP.BIN"
        "${COMTRACE_STRUCT_FIXTURE_DIR}/MSG00001.bin"
    )
    add_custom_command(
        OUTPUT ${COMTRACE_STRUCT_GENERATED_FILES}
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${COMTRACE_STRUCT_FIXTURE_DIR}"
        COMMAND "${COMTRACE_MC_EXECUTABLE}" -um -h "${COMTRACE_STRUCT_FIXTURE_DIR}" -r "${COMTRACE_STRUCT_FIXTURE_DIR}" "${COMTRACE_STRUCT_FIXTURE_DIR}/struct_fixture.man"
        DEPENDS "${COMTRACE_STRUCT_FIXTURE_DIR}/struct_fixture.man" "${CMAKE_CURRENT_SOURCE_DIR}/tests/struct_fixture.man"
        VERBATIM
    )
    target_sources(ComTraceStructFixture PRIVATE "${COMTRACE_STRUCT_FIXTURE_DIR}/struct_fixture.rc" "${COMTRACE_STRUCT_FIXTURE_DIR}/struct_fixture.h")
    target_include_directories(ComTraceStructFixture PRIVATE "${COMTRACE_STRUCT_FIXTURE_DIR}")
    if(MSVC)
        target_compile_options(ComTraceStructFixture PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceStructFixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(
        NAME comtrace_inspect_struct
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DFIXTURE_EXE=$<TARGET_FILE:ComTraceStructFixture>"
            "-DMANIFEST_FILE=${COMTRACE_STRUCT_FIXTURE_DIR}/struct_fixture.man"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/struct-cli-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/struct_cli_case.cmake"
    )
    set_tests_properties(comtrace_inspect_struct PROPERTIES RUN_SERIAL TRUE)
    add_executable(ComTraceIdentityFixture tests/identity_fixture.c)
    target_link_libraries(ComTraceIdentityFixture PRIVATE Advapi32)
    set(COMTRACE_IDENTITY_FIXTURE_DIR "${CMAKE_CURRENT_BINARY_DIR}/identity-fixture/$<CONFIG>")
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/tests/identity_fixture.man" COMTRACE_IDENTITY_MANIFEST_CONTENT)
    string(REPLACE "COMTRACE_IDENTITY_FIXTURE_PATH" "$<TARGET_FILE:ComTraceIdentityFixture>" COMTRACE_IDENTITY_MANIFEST_CONTENT "${COMTRACE_IDENTITY_MANIFEST_CONTENT}")
    file(GENERATE OUTPUT "${COMTRACE_IDENTITY_FIXTURE_DIR}/identity_fixture.man" CONTENT "${COMTRACE_IDENTITY_MANIFEST_CONTENT}")
    set(COMTRACE_IDENTITY_GENERATED_FILES
        "${COMTRACE_IDENTITY_FIXTURE_DIR}/identity_fixture.h"
        "${COMTRACE_IDENTITY_FIXTURE_DIR}/identity_fixture.rc"
        "${COMTRACE_IDENTITY_FIXTURE_DIR}/identity_fixtureTEMP.BIN"
        "${COMTRACE_IDENTITY_FIXTURE_DIR}/MSG00001.bin"
    )
    add_custom_command(
        OUTPUT ${COMTRACE_IDENTITY_GENERATED_FILES}
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${COMTRACE_IDENTITY_FIXTURE_DIR}"
        COMMAND "${COMTRACE_MC_EXECUTABLE}" -um -h "${COMTRACE_IDENTITY_FIXTURE_DIR}" -r "${COMTRACE_IDENTITY_FIXTURE_DIR}" "${COMTRACE_IDENTITY_FIXTURE_DIR}/identity_fixture.man"
        DEPENDS "${COMTRACE_IDENTITY_FIXTURE_DIR}/identity_fixture.man" "${CMAKE_CURRENT_SOURCE_DIR}/tests/identity_fixture.man"
        VERBATIM
    )
    target_sources(ComTraceIdentityFixture PRIVATE "${COMTRACE_IDENTITY_FIXTURE_DIR}/identity_fixture.rc" "${COMTRACE_IDENTITY_FIXTURE_DIR}/identity_fixture.h")
    target_include_directories(ComTraceIdentityFixture PRIVATE "${COMTRACE_IDENTITY_FIXTURE_DIR}")
    if(MSVC)
        target_compile_options(ComTraceIdentityFixture PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceIdentityFixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(
        NAME comtrace_com_identity
        COMMAND "${CMAKE_COMMAND}"
            "-DFIXTURE_EXE=$<TARGET_FILE:ComTraceIdentityFixture>"
            "-DTEST_EXE=$<TARGET_FILE:ComTraceComIdentityTests>"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DCOMTRACE_ARCHIVE_EXE=$<TARGET_FILE:ComTraceArchive>"
            "-DMANIFEST_FILE=${COMTRACE_IDENTITY_FIXTURE_DIR}/identity_fixture.man"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/identity-cli-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/com_identity_case.cmake"
    )
    set_tests_properties(comtrace_com_identity PROPERTIES RUN_SERIAL TRUE)
    add_test(
        NAME comtrace_com_registry_cli
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/com_registry_catalog_case.cmake"
    )

    add_executable(ComTraceDynamicFixture tests/dynamic_fixture.c)
    target_link_libraries(ComTraceDynamicFixture PRIVATE Advapi32)
    set(COMTRACE_DYNAMIC_FIXTURE_DIR "${CMAKE_CURRENT_BINARY_DIR}/dynamic-fixture/$<CONFIG>")
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/tests/dynamic_fixture.man" COMTRACE_DYNAMIC_MANIFEST_CONTENT)
    string(REPLACE "COMTRACE_DYNAMIC_FIXTURE_PATH" "$<TARGET_FILE:ComTraceDynamicFixture>" COMTRACE_DYNAMIC_MANIFEST_CONTENT "${COMTRACE_DYNAMIC_MANIFEST_CONTENT}")
    file(GENERATE OUTPUT "${COMTRACE_DYNAMIC_FIXTURE_DIR}/dynamic_fixture.man" CONTENT "${COMTRACE_DYNAMIC_MANIFEST_CONTENT}")
    set(COMTRACE_DYNAMIC_GENERATED_FILES
        "${COMTRACE_DYNAMIC_FIXTURE_DIR}/dynamic_fixture.h"
        "${COMTRACE_DYNAMIC_FIXTURE_DIR}/dynamic_fixture.rc"
        "${COMTRACE_DYNAMIC_FIXTURE_DIR}/dynamic_fixtureTEMP.BIN"
        "${COMTRACE_DYNAMIC_FIXTURE_DIR}/MSG00001.bin"
    )
    add_custom_command(
        OUTPUT ${COMTRACE_DYNAMIC_GENERATED_FILES}
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${COMTRACE_DYNAMIC_FIXTURE_DIR}"
        COMMAND "${COMTRACE_MC_EXECUTABLE}" -um -h "${COMTRACE_DYNAMIC_FIXTURE_DIR}" -r "${COMTRACE_DYNAMIC_FIXTURE_DIR}" "${COMTRACE_DYNAMIC_FIXTURE_DIR}/dynamic_fixture.man"
        DEPENDS "${COMTRACE_DYNAMIC_FIXTURE_DIR}/dynamic_fixture.man" "${CMAKE_CURRENT_SOURCE_DIR}/tests/dynamic_fixture.man"
        VERBATIM
    )
    target_sources(ComTraceDynamicFixture PRIVATE "${COMTRACE_DYNAMIC_FIXTURE_DIR}/dynamic_fixture.rc" "${COMTRACE_DYNAMIC_FIXTURE_DIR}/dynamic_fixture.h")
    target_include_directories(ComTraceDynamicFixture PRIVATE "${COMTRACE_DYNAMIC_FIXTURE_DIR}")
    if(MSVC)
        target_compile_options(ComTraceDynamicFixture PRIVATE /W4 /WX /wd5105 /utf-8)
    else()
        target_compile_options(ComTraceDynamicFixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(
        NAME comtrace_inspect_dynamic_properties
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DFIXTURE_EXE=$<TARGET_FILE:ComTraceDynamicFixture>"
            "-DMANIFEST_FILE=${COMTRACE_DYNAMIC_FIXTURE_DIR}/dynamic_fixture.man"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/dynamic-cli-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/dynamic_cli_case.cmake"
    )
    set_tests_properties(comtrace_inspect_dynamic_properties PROPERTIES RUN_SERIAL TRUE)
    set_tests_properties(
        comtrace_com_lifetime_capture
        comtrace_com_server_activation
        comtrace_lifetime_compare
        comtrace_dde_instrumentation
        comtrace_archive_etl
        comtrace_inspect_fixed_array
        comtrace_inspect_struct
        comtrace_com_identity
        comtrace_inspect_dynamic_properties
        PROPERTIES
        SKIP_REGULAR_EXPRESSION "SKIP: elevated privileges required"
    )
    add_test(NAME comtrace_smoke COMMAND ComTrace --self-test)
    add_test(NAME comtrace_help COMMAND ComTrace --help)
    set_tests_properties(
        comtrace_help
        PROPERTIES PASS_REGULAR_EXPRESSION "What would you like to do"
    )
    add_test(NAME comtrace_help_capture COMMAND ComTrace --help)
    set_tests_properties(comtrace_help_capture PROPERTIES PASS_REGULAR_EXPRESSION "--capture 60 capture.etl")
    add_test(NAME comtrace_help_inspect COMMAND ComTrace --help)
    set_tests_properties(comtrace_help_inspect PROPERTIES PASS_REGULAR_EXPRESSION "--inspect capture.etl 200")
    add_test(NAME comtrace_help_pe_runtime_link COMMAND ComTrace --help)
    set_tests_properties(comtrace_help_pe_runtime_link PROPERTIES
        PASS_REGULAR_EXPRESSION "--inspect capture.etl --analysis-json --pe-image application.exe --pid 1234 --generation 1"
    )
    add_test(
        NAME comtrace_pe_runtime_cli_arguments
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/pe-runtime-cli-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/pe_runtime_cli_case.cmake"
    )
    set_tests_properties(comtrace_pe_runtime_cli_arguments PROPERTIES TIMEOUT 60)
    add_test(NAME comtrace_help_search COMMAND ComTrace --help)
    set_tests_properties(comtrace_help_search PROPERTIES PASS_REGULAR_EXPRESSION "--search capture.etl --com --pid 1234")
    add_test(NAME comtrace_help_compare COMMAND ComTrace --help)
    set_tests_properties(comtrace_help_compare PROPERTIES PASS_REGULAR_EXPRESSION "--compare before.ctra after.ctra --json")
    add_test(NAME comtrace_help_registry COMMAND ComTrace --help)
    set_tests_properties(comtrace_help_registry PROPERTIES PASS_REGULAR_EXPRESSION "--com-registry --view 64 --json")
    add_test(NAME comtrace_help_archive COMMAND ComTrace --help)
    set_tests_properties(comtrace_help_archive PROPERTIES PASS_REGULAR_EXPRESSION "ComTraceArchive.exe.*--recover damaged.ctra")
    add_test(NAME comtrace_help_property_filters COMMAND ComTrace --help)
    set_tests_properties(comtrace_help_property_filters PROPERTIES PASS_REGULAR_EXPRESSION "--greater-or-equal <number>")
    add_test(NAME comtrace_help_diagnostics COMMAND ComTrace --help)
    set_tests_properties(comtrace_help_diagnostics PROPERTIES PASS_REGULAR_EXPRESSION "--self-test")
    add_test(NAME comtrace_no_arguments COMMAND ComTrace)
    set_tests_properties(
        comtrace_no_arguments
        PROPERTIES PASS_REGULAR_EXPRESSION "What would you like to do"
    )
    add_test(NAME comtrace_version COMMAND ComTrace --version)
    set_tests_properties(comtrace_version PROPERTIES
        PASS_REGULAR_EXPRESSION "ComTrace ${PROJECT_VERSION}"
    )
    add_test(NAME comtrace_archive_version COMMAND ComTraceArchive --version)
    set_tests_properties(comtrace_archive_version PROPERTIES
        PASS_REGULAR_EXPRESSION "ComTraceArchive ${PROJECT_VERSION}"
    )
    add_test(NAME comtrace_provider_inventory COMMAND ComTrace --providers)
    add_test(NAME comtrace_invalid_argument COMMAND ComTrace --invalid)
    add_test(
        NAME comtrace_capture_invalid_duration
        COMMAND ComTrace --capture 0 C:/ComTrace-invalid.etl
    )
    set_tests_properties(
        comtrace_invalid_argument
        comtrace_capture_invalid_duration
        PROPERTIES WILL_FAIL TRUE
    )

    foreach(case_name duration_empty duration_zero duration_negative duration_plus duration_text duration_whitespace duration_high duration_overflow duration_minimum duration_maximum empty_output invalid_extension existing_output missing_directory)
        add_test(
            NAME comtrace_capture_${case_name}
            COMMAND "${CMAKE_COMMAND}"
                "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
                "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/capture-tests"
                "-DCASE=${case_name}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/capture_cli_case.cmake"
        )
    endforeach()

    foreach(case_name invalid_limit limit_too_high limit_overflow limit_nonnumeric limit_plus_sign limit_minus_sign limit_whitespace limit_minimum limit_maximum missing_file directory_path empty_file malformed_file)
        add_test(
            NAME comtrace_inspect_${case_name}
            COMMAND "${CMAKE_COMMAND}"
                "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
                "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/inspect-tests"
                "-DCASE=${case_name}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/inspect_cli_case.cmake"
        )
    endforeach()
    add_test(
        NAME comtrace_search_cli_arguments
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_EXE=$<TARGET_FILE:ComTrace>"
            "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/search-cli-tests"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/search_cli_case.cmake"
    )
    set_tests_properties(comtrace_search_cli_arguments PROPERTIES TIMEOUT 120)

    add_test(
        NAME comtrace_pe_cli_self_inspection_json
        COMMAND $<TARGET_FILE:ComTrace> --inspect-pe $<TARGET_FILE:ComTrace> --json
    )
    set_tests_properties(comtrace_pe_cli_self_inspection_json PROPERTIES
        PASS_REGULAR_EXPRESSION "\"schema_id\":\"comtrace.analysis\""
    )
    add_test(
        NAME comtrace_pe_cli_self_inspection_text
        COMMAND $<TARGET_FILE:ComTrace> --inspect-pe $<TARGET_FILE:ComTrace>
    )
    set_tests_properties(comtrace_pe_cli_self_inspection_text PROPERTIES
        PASS_REGULAR_EXPRESSION "PE image:"
    )

    if(CMAKE_CONFIGURATION_TYPES)
        set(COMTRACE_MULTI_CONFIG TRUE)
    else()
        set(COMTRACE_MULTI_CONFIG FALSE)
    endif()
    add_test(
        NAME comtrace_installed_public_api
        COMMAND "${CMAKE_COMMAND}"
            "-DCOMTRACE_BUILD_DIR=${CMAKE_CURRENT_BINARY_DIR}"
            "-DCOMTRACE_CLIENT_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/tests/public_api_client"
            "-DCOMTRACE_TEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/installed-public-api"
            "-DCOMTRACE_CONFIGURATION=$<CONFIG>"
            "-DCOMTRACE_GENERATOR=${CMAKE_GENERATOR}"
            "-DCOMTRACE_GENERATOR_PLATFORM=${CMAKE_GENERATOR_PLATFORM}"
            "-DCOMTRACE_GENERATOR_TOOLSET=${CMAKE_GENERATOR_TOOLSET}"
            "-DCOMTRACE_MULTI_CONFIG=${COMTRACE_MULTI_CONFIG}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/public_api_install_case.cmake"
    )
    set_tests_properties(comtrace_installed_public_api PROPERTIES TIMEOUT 180)

    foreach(target
        ComTraceArchiveWriterTests
        ComTraceArchiveEtlTests
        ComTraceArchiveReaderTests
        ComTraceArchiveTestFixture
    )
        target_sources(${target} PRIVATE src/archive_checksum.c)
    endforeach()
endif()

include(CMakePackageConfigHelpers)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ComTraceConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/ComTraceConfig.cmake"
    INSTALL_DESTINATION lib/cmake/ComTrace
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/ComTraceConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}"
    COMPATIBILITY SameMajorVersion
)

install(TARGETS ComTrace ComTraceArchive ComTraceComLifetimeFixture
    RUNTIME DESTINATION .
)
install(TARGETS ComTraceLifetimeInstrumentation ComTraceDdeInstrumentation ComTraceDataModel
    EXPORT ComTraceTargets
    ARCHIVE DESTINATION lib
)
install(EXPORT ComTraceTargets
    FILE ComTraceTargets.cmake
    NAMESPACE ComTrace::
    DESTINATION lib/cmake/ComTrace
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/ComTraceConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/ComTraceConfigVersion.cmake"
    DESTINATION lib/cmake/ComTrace
)
install(FILES
    include/comtrace_lifetime.h
    include/comtrace_dde.h
    include/comtrace_analysis.h
    DESTINATION include
)
install(FILES README.md LICENSE DESTINATION .)
install(DIRECTORY docs DESTINATION .)
install(DIRECTORY schemas DESTINATION .)
install(DIRECTORY scripts DESTINATION .)

add_executable(ComTraceOleActivityFixture tests/ole_activity_fixture.c)
target_link_libraries(ComTraceOleActivityFixture PRIVATE Ole32 Shell32)
install(TARGETS ComTraceOleActivityFixture RUNTIME DESTINATION .)

if(MSVC)
    target_compile_options(ComTraceOleActivityFixture PRIVATE /W4 /WX /wd5105 /utf-8)
else()
    target_compile_options(ComTraceOleActivityFixture PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

if(BUILD_TESTING)
    add_test(NAME comtrace_ole_activity_fixture COMMAND ComTraceOleActivityFixture)
    set_tests_properties(comtrace_ole_activity_fixture PROPERTIES TIMEOUT 30)
endif()

set(CPACK_PACKAGE_NAME "ComTrace")
set(CPACK_PACKAGE_VENDOR "ComTrace")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Windows ETW COM/OLE trace tools")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_FILE_NAME "ComTrace-${PROJECT_VERSION}-windows-x64")
set(CPACK_GENERATOR "ZIP")
include(CPack)
