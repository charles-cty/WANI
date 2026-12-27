# Keep the host import libraries out of application links.
set(CMAKE_C_STANDARD_LIBRARIES "")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
function(wani_native_application target source)
    add_executable(${target} "${PROJECT_SOURCE_DIR}/${source}" start.c)
    target_compile_options(${target} PRIVATE /O2 /GS- /Zl /utf-8)
    target_link_libraries(${target} PRIVATE wani-win32 "${PROJECT_BINARY_DIR}/ntdll_crt.lib")
    target_link_options(${target} PRIVATE /NODEFAULTLIB /ENTRY:wani_start /SUBSYSTEM:CONSOLE
        /STACK:8388608,8388608 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT)
endfunction()

wani_native_application(uppercase-wani examples/win32/uppercase.c)
if(BUILD_TESTING)
    wani_native_application(native-sdk-test tests/native-sdk.c)
endif()
