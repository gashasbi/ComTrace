if(NOT DEFINED COMTRACE_BUILD_DIR OR
   NOT DEFINED COMTRACE_CLIENT_SOURCE_DIR OR
   NOT DEFINED COMTRACE_TEST_ROOT OR
   NOT DEFINED COMTRACE_CONFIGURATION)
    message(FATAL_ERROR "Installed public API test arguments are incomplete.")
endif()

file(REMOVE_RECURSE "${COMTRACE_TEST_ROOT}")
set(install_dir "${COMTRACE_TEST_ROOT}/install")
set(client_build_dir "${COMTRACE_TEST_ROOT}/client-build")

execute_process(
    COMMAND "${CMAKE_COMMAND}" --install "${COMTRACE_BUILD_DIR}"
        --config "${COMTRACE_CONFIGURATION}"
        --prefix "${install_dir}"
    RESULT_VARIABLE install_result
    OUTPUT_VARIABLE install_output
    ERROR_VARIABLE install_error
)
if(NOT install_result EQUAL 0)
    message(FATAL_ERROR "ComTrace install failed.\n${install_output}\n${install_error}")
endif()

set(configure_command
    "${CMAKE_COMMAND}"
    -S "${COMTRACE_CLIENT_SOURCE_DIR}"
    -B "${client_build_dir}"
    "-DCMAKE_PREFIX_PATH=${install_dir}"
    "-DCMAKE_BUILD_TYPE=${COMTRACE_CONFIGURATION}"
)
if(DEFINED COMTRACE_GENERATOR AND NOT COMTRACE_GENERATOR STREQUAL "")
    list(APPEND configure_command -G "${COMTRACE_GENERATOR}")
endif()
if(DEFINED COMTRACE_GENERATOR_PLATFORM AND NOT COMTRACE_GENERATOR_PLATFORM STREQUAL "")
    list(APPEND configure_command -A "${COMTRACE_GENERATOR_PLATFORM}")
endif()
if(DEFINED COMTRACE_GENERATOR_TOOLSET AND NOT COMTRACE_GENERATOR_TOOLSET STREQUAL "")
    list(APPEND configure_command -T "${COMTRACE_GENERATOR_TOOLSET}")
endif()

execute_process(
    COMMAND ${configure_command}
    RESULT_VARIABLE configure_result
    OUTPUT_VARIABLE configure_output
    ERROR_VARIABLE configure_error
)
if(NOT configure_result EQUAL 0)
    message(FATAL_ERROR "External ComTrace client configure failed.\n${configure_output}\n${configure_error}")
endif()

execute_process(
    COMMAND "${CMAKE_COMMAND}" --build "${client_build_dir}"
        --config "${COMTRACE_CONFIGURATION}"
        --parallel
    RESULT_VARIABLE build_result
    OUTPUT_VARIABLE build_output
    ERROR_VARIABLE build_error
)
if(NOT build_result EQUAL 0)
    message(FATAL_ERROR "External ComTrace client build failed.\n${build_output}\n${build_error}")
endif()

foreach(client_name IN ITEMS ComTraceInstalledClient ComTraceInstalledV040Client)
    if(COMTRACE_MULTI_CONFIG)
        set(client_executable "${client_build_dir}/${COMTRACE_CONFIGURATION}/${client_name}.exe")
    else()
        set(client_executable "${client_build_dir}/${client_name}.exe")
    endif()
    if(NOT EXISTS "${client_executable}")
        message(FATAL_ERROR "External client executable was not created: ${client_executable}")
    endif()

    execute_process(
        COMMAND "${client_executable}"
        RESULT_VARIABLE run_result
        OUTPUT_VARIABLE run_output
        ERROR_VARIABLE run_error
    )
    if(NOT run_result EQUAL 0 OR NOT run_output MATCHES "Installed ComTrace public API: PASS")
        message(FATAL_ERROR "External ComTrace client ${client_name} failed.\n${run_output}\n${run_error}")
    endif()
endforeach()

message(STATUS "Installed ComTrace public API and v0.4.0 compatibility clients: PASS")
