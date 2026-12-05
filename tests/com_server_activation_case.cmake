include("${CMAKE_CURRENT_LIST_DIR}/require_admin.cmake")
comtrace_check_admin(COMTRACE_IS_ADMIN)
if(NOT COMTRACE_IS_ADMIN)
    message("SKIP: elevated privileges required")
    return()
endif()

if(NOT DEFINED COMTRACE_EXE OR NOT DEFINED COMTRACE_ARCHIVE_EXE OR NOT DEFINED CLIENT_EXE OR NOT DEFINED SERVER_DLL OR NOT DEFINED TEST_DIR)
    message(FATAL_ERROR "COM server activation test arguments are incomplete.")
endif()
if(NOT EXISTS "${COMTRACE_EXE}" OR NOT EXISTS "${COMTRACE_ARCHIVE_EXE}" OR NOT EXISTS "${CLIENT_EXE}" OR NOT EXISTS "${SERVER_DLL}")
    message(FATAL_ERROR "COM server activation test binary is missing.")
endif()
file(MAKE_DIRECTORY "${TEST_DIR}")
file(REMOVE "${TEST_DIR}/com-server-activation.etl" "${TEST_DIR}/com-server-activation.ctra")
execute_process(COMMAND "${CLIENT_EXE}" "${SERVER_DLL}" "${TEST_DIR}/com-server-activation.etl"
    RESULT_VARIABLE client_result OUTPUT_VARIABLE client_output ERROR_VARIABLE client_error TIMEOUT 60)
if(NOT client_result EQUAL 0)
    message(FATAL_ERROR "Real COM server activation client failed (exit=${client_result}).\nstdout: ${client_output}\nstderr: ${client_error}")
endif()
if(NOT EXISTS "${TEST_DIR}/com-server-activation.etl")
    message(FATAL_ERROR "COM server client did not create an ETL file.")
endif()
execute_process(COMMAND "${COMTRACE_EXE}" --inspect "${TEST_DIR}/com-server-activation.etl" 500
    RESULT_VARIABLE inspect_result OUTPUT_VARIABLE inspect_output ERROR_VARIABLE inspect_error TIMEOUT 60)
if(NOT inspect_result EQUAL 0)
    message(FATAL_ERROR "ComTrace could not inspect the COM server ETL.")
endif()
foreach(expected
    "COM timeline summary"
    "operation=COM_CreateInstance"
    "operation=COM_GetClassObject"
    "COM object lifetime timeline summary"
    "Objects tracked: 2"
    "Objects created: 2"
    "Objects with explicit destruction: 2"
    "com_lifetime_instrumentation_id="
    "com_lifetime_clsid={7A2C9E41-6D53-4F80-9125-384B5C6D7E8F}"
    "com_lifetime_iid={8B3DA052-7E64-4091-A236-495C6D7E8F90}"
    "com_lifetime_iid={9C4EB163-8F75-41A2-B347-5A6D7E8F90A1}"
)
    string(FIND "${inspect_output}" "${expected}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "Missing COM server ETL evidence.")
    endif()
endforeach()

execute_process(COMMAND "${COMTRACE_ARCHIVE_EXE}" "${TEST_DIR}/com-server-activation.etl" "${TEST_DIR}/com-server-activation.ctra"
    RESULT_VARIABLE archive_result OUTPUT_VARIABLE archive_output ERROR_VARIABLE archive_error TIMEOUT 60)
if(NOT archive_result EQUAL 0 OR NOT EXISTS "${TEST_DIR}/com-server-activation.ctra")
    message(FATAL_ERROR "COM server ETL to CTRA conversion failed: ${archive_output}${archive_error}")
endif()

execute_process(COMMAND "${COMTRACE_ARCHIVE_EXE}" --inspect "${TEST_DIR}/com-server-activation.ctra"
    RESULT_VARIABLE archive_inspect_result OUTPUT_VARIABLE archive_inspect_output ERROR_VARIABLE archive_inspect_error TIMEOUT 60)
if(NOT archive_inspect_result EQUAL 0 OR
   NOT archive_inspect_output MATCHES "Archive validation: PASS" OR
   NOT archive_inspect_output MATCHES "Checksum: CRC32 valid")
    message(FATAL_ERROR "COM server CTRA validation failed: ${archive_inspect_output}${archive_inspect_error}")
endif()

execute_process(COMMAND "${COMTRACE_EXE}" --compare "${TEST_DIR}/com-server-activation.etl" "${TEST_DIR}/com-server-activation.ctra" --json
    RESULT_VARIABLE compare_result OUTPUT_VARIABLE compare_output ERROR_VARIABLE compare_error TIMEOUT 60)
if(NOT compare_result EQUAL 0)
    message(FATAL_ERROR "COM ETL/CTRA JSON comparison failed: ${compare_error}")
endif()

string(JSON schema_version ERROR_VARIABLE json_error GET "${compare_output}" schema_version)
string(JSON left_events ERROR_VARIABLE left_events_error GET "${compare_output}" left events)
string(JSON right_events ERROR_VARIABLE right_events_error GET "${compare_output}" right events)
string(JSON left_types ERROR_VARIABLE left_types_error GET "${compare_output}" left event_types)
string(JSON right_types ERROR_VARIABLE right_types_error GET "${compare_output}" right event_types)
string(JSON event_changes ERROR_VARIABLE event_changes_error LENGTH "${compare_output}" event_type_changes)
string(JSON object_changes ERROR_VARIABLE object_changes_error LENGTH "${compare_output}" object_changes)
string(JSON left_lifetimes ERROR_VARIABLE left_lifetimes_error LENGTH "${compare_output}" object_lifetimes left)
string(JSON right_lifetimes ERROR_VARIABLE right_lifetimes_error LENGTH "${compare_output}" object_lifetimes right)
string(JSON lifetime_changes ERROR_VARIABLE lifetime_changes_error LENGTH "${compare_output}" object_lifetime_changes)
string(JSON left_lifetime_objects ERROR_VARIABLE left_objects_error GET "${compare_output}" lifetime_summary left_objects)
string(JSON right_lifetime_objects ERROR_VARIABLE right_objects_error GET "${compare_output}" lifetime_summary right_objects)
string(JSON lifetime_added GET "${compare_output}" lifetime_summary added)
string(JSON lifetime_removed GET "${compare_output}" lifetime_summary removed)
string(JSON lifetime_changed GET "${compare_output}" lifetime_summary changed)
string(JSON left_com_matched GET "${compare_output}" timeline_summary left_com matched)
string(JSON right_com_matched GET "${compare_output}" timeline_summary right_com matched)

if(json_error OR left_events_error OR right_events_error OR left_types_error OR right_types_error OR
   event_changes_error OR object_changes_error OR left_lifetimes_error OR right_lifetimes_error OR lifetime_changes_error OR
   left_objects_error OR right_objects_error OR
   NOT schema_version EQUAL 1 OR left_events LESS 1 OR NOT left_events EQUAL right_events OR
   NOT left_types EQUAL right_types OR event_changes GREATER 0 OR object_changes GREATER 0 OR
   NOT left_lifetimes EQUAL 2 OR NOT right_lifetimes EQUAL 2 OR lifetime_changes GREATER 0 OR
   NOT left_lifetime_objects EQUAL 2 OR NOT right_lifetime_objects EQUAL 2 OR
   lifetime_added GREATER 0 OR lifetime_removed GREATER 0 OR lifetime_changed GREATER 0 OR
   NOT left_com_matched EQUAL right_com_matched)
    message(FATAL_ERROR "COM ETL/CTRA round-trip semantic comparison failed: ${compare_output}")
endif()

string(FIND "${compare_output}" "instrumentation_id" instrumentation_field)
if(instrumentation_field EQUAL -1)
    message(FATAL_ERROR "COM lifetime JSON is missing the module instrumentation identifier.")
endif()

message(STATUS "COM server activation, multiple IIDs, aggregation, CTRA checksum, and ETL/CTRA lifetime comparison passed.")
