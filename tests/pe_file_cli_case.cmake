if(NOT DEFINED PE_TEST_EXE OR NOT DEFINED COMTRACE_EXE OR
   NOT DEFINED TEST_DIR OR NOT DEFINED PE_FIXTURE_MANIFEST)
    message(FATAL_ERROR "PE_TEST_EXE, COMTRACE_EXE, TEST_DIR, and PE_FIXTURE_MANIFEST are required.")
endif()

foreach(required_file IN ITEMS "${PE_TEST_EXE}" "${COMTRACE_EXE}" "${PE_FIXTURE_MANIFEST}")
    if(NOT EXISTS "${required_file}")
        message(FATAL_ERROR "Required PE fixture test input does not exist: ${required_file}")
    endif()
endforeach()

file(READ "${PE_FIXTURE_MANIFEST}" fixture_manifest)
string(JSON manifest_format ERROR_VARIABLE manifest_error GET "${fixture_manifest}" format_version)
if(manifest_error OR NOT manifest_format EQUAL 1)
    message(FATAL_ERROR "PE fixture manifest is invalid or has an unsupported format.")
endif()

string(JSON generator GET "${fixture_manifest}" generator)
if(NOT generator STREQUAL "ComTracePeTests")
    message(FATAL_ERROR "Unexpected PE fixture generator: ${generator}")
endif()

string(JSON case_count LENGTH "${fixture_manifest}" cases)
if(case_count LESS 1)
    message(FATAL_ERROR "PE fixture manifest does not contain any cases.")
endif()

file(MAKE_DIRECTORY "${TEST_DIR}")

math(EXPR last_case "${case_count} - 1")
foreach(case_index RANGE 0 ${last_case})
    string(JSON case_name GET "${fixture_manifest}" cases ${case_index} name)
    string(JSON fixture_name GET "${fixture_manifest}" cases ${case_index} file)
    string(JSON generator_option GET "${fixture_manifest}" cases ${case_index} generator_option)
    string(JSON expected_architecture GET "${fixture_manifest}" cases ${case_index} expected_architecture)

    set(fixture_path "${TEST_DIR}/${fixture_name}")
    set(actual_json_path "${TEST_DIR}/${case_name}.actual.json")
    file(REMOVE "${fixture_path}" "${actual_json_path}")

    execute_process(
        COMMAND "${PE_TEST_EXE}" "${generator_option}" "${fixture_path}"
        RESULT_VARIABLE generator_result
        OUTPUT_VARIABLE generator_output
        ERROR_VARIABLE generator_error
        TIMEOUT 20
    )
    if(NOT "${generator_result}" STREQUAL "0")
        message(FATAL_ERROR "PE fixture generation failed for ${case_name}: ${generator_output}${generator_error}")
    endif()
    if(NOT EXISTS "${fixture_path}")
        message(FATAL_ERROR "PE fixture generator did not create: ${fixture_path}")
    endif()
    file(SIZE "${fixture_path}" fixture_size)
    if(fixture_size LESS 512)
        message(FATAL_ERROR "Generated PE fixture is unexpectedly small: ${fixture_path} (${fixture_size} bytes)")
    endif()

    execute_process(
        COMMAND "${COMTRACE_EXE}" --inspect-pe "${fixture_path}" --json
        RESULT_VARIABLE inspect_result
        OUTPUT_VARIABLE actual_json
        ERROR_VARIABLE inspect_error
        TIMEOUT 30
    )
    if(NOT "${inspect_result}" STREQUAL "0")
        message(FATAL_ERROR "PE image inspection failed for ${case_name}: ${inspect_error}")
    endif()
    file(WRITE "${actual_json_path}" "${actual_json}")

    string(JSON schema_id ERROR_VARIABLE schema_error GET "${actual_json}" schema_id)
    if(schema_error OR NOT schema_id STREQUAL "comtrace.analysis")
        message(FATAL_ERROR "PE image ${case_name} did not emit a valid comtrace.analysis document.")
    endif()
    string(JSON schema_version ERROR_VARIABLE version_error GET "${actual_json}" schema_version)
    if(version_error OR NOT schema_version EQUAL 1)
        message(FATAL_ERROR "PE image ${case_name} emitted an unsupported analysis schema version.")
    endif()
    string(JSON entity_count ERROR_VARIABLE entity_error LENGTH "${actual_json}" entities)
    if(entity_error OR entity_count LESS 1)
        message(FATAL_ERROR "PE image ${case_name} did not emit any analysis entities.")
    endif()

    string(FIND "${actual_json}" "${expected_architecture}" architecture_found)
    if(architecture_found EQUAL -1)
        message(FATAL_ERROR "PE image ${case_name} did not report architecture ${expected_architecture}.")
    endif()

    string(JSON fragment_count LENGTH "${fixture_manifest}" cases ${case_index} required_json_fragments)
    math(EXPR last_fragment "${fragment_count} - 1")
    foreach(fragment_index RANGE 0 ${last_fragment})
        string(JSON expected_fragment GET "${fixture_manifest}" cases ${case_index} required_json_fragments ${fragment_index})
        string(FIND "${actual_json}" "${expected_fragment}" fragment_found)
        if(fragment_found EQUAL -1)
            message(FATAL_ERROR "PE image ${case_name} JSON is missing expected content: ${expected_fragment}")
        endif()
    endforeach()
endforeach()

message(STATUS "Versioned PE32 and PE32+ fixture CLI contract validation passed.")
