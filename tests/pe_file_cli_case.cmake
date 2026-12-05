if(NOT DEFINED PE_TEST_EXE OR NOT DEFINED COMTRACE_EXE OR NOT DEFINED TEST_DIR)
    message(FATAL_ERROR "PE_TEST_EXE, COMTRACE_EXE, and TEST_DIR are required.")
endif()

if(NOT EXISTS "${PE_TEST_EXE}")
    message(FATAL_ERROR "PE fixture generator not found: ${PE_TEST_EXE}")
endif()
if(NOT EXISTS "${COMTRACE_EXE}")
    message(FATAL_ERROR "ComTrace executable not found: ${COMTRACE_EXE}")
endif()

file(MAKE_DIRECTORY "${TEST_DIR}")
set(pe32_path "${TEST_DIR}/fixture-pe32.exe")
set(pe64_path "${TEST_DIR}/fixture-pe64.exe")
file(REMOVE "${pe32_path}" "${pe64_path}")

function(create_fixture mode path)
    execute_process(
        COMMAND "${PE_TEST_EXE}" "${mode}" "${path}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 20
    )
    if(NOT "${result}" STREQUAL "0")
        message(FATAL_ERROR "PE fixture generation failed for ${mode}: ${output}${error}")
    endif()
    if(NOT EXISTS "${path}")
        message(FATAL_ERROR "PE fixture was not created: ${path}")
    endif()
    file(SIZE "${path}" fixture_size)
    if(fixture_size LESS 512)
        message(FATAL_ERROR "PE fixture is unexpectedly small: ${path} (${fixture_size} bytes)")
    endif()
endfunction()

function(inspect_fixture label path expected_architecture)
    execute_process(
        COMMAND "${COMTRACE_EXE}" --inspect-pe "${path}" --json
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )
    if(NOT "${result}" STREQUAL "0")
        message(FATAL_ERROR "${label} file inspection failed: ${output}${error}")
    endif()
    string(FIND "${output}" "${expected_architecture}" architecture_found)
    if(architecture_found EQUAL -1)
        message(FATAL_ERROR "${label} output does not contain architecture ${expected_architecture}.")
    endif()
    string(FIND "${output}" "\"binary_module\"" module_found)
    if(module_found EQUAL -1)
        message(FATAL_ERROR "${label} output does not contain the binary module entity.")
    endif()
endfunction()

create_fixture("--write-pe32" "${pe32_path}")
create_fixture("--write-pe64" "${pe64_path}")

inspect_fixture("PE32" "${pe32_path}" "x86")
inspect_fixture("PE32+" "${pe64_path}" "x64")

execute_process(
    COMMAND "${COMTRACE_EXE}" --inspect-pe "${pe32_path}" --json
    RESULT_VARIABLE pe32_result
    OUTPUT_VARIABLE pe32_json
    ERROR_VARIABLE pe32_error
    TIMEOUT 30
)
if(NOT "${pe32_result}" STREQUAL "0")
    message(FATAL_ERROR "PE32 JSON export failed: ${pe32_error}")
endif()
foreach(expected IN ITEMS "CreateFileW" "MessageBoxW" "fixture.pdb" "binary_tls_callback")
    string(FIND "${pe32_json}" "${expected}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "PE32 JSON output is missing expected content: ${expected}")
    endif()
endforeach()

message(STATUS "PE32 and PE32+ file inspection CLI validation passed.")
