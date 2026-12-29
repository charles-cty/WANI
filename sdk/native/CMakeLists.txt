# Applications are ordinary PE images; the worker binds their imports to Wine.
set(CMAKE_C_STANDARD_LIBRARIES "")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
function(wani_native_application target source)
    add_executable(${target} "${PROJECT_SOURCE_DIR}/${source}")
    set_target_properties(${target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON MSVC_RUNTIME_LIBRARY MultiThreadedDLL)
    target_compile_options(${target} PRIVATE /O2 /GS- /utf-8)
    target_link_libraries(${target} PRIVATE mincore ntdll shlwapi)
    target_link_options(${target} PRIVATE /STACK:8388608,8388608 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT)
endfunction()

wani_native_application(uppercase-wani examples/win32/uppercase.c)
add_executable(wani-worker-pe pe-start.c)
target_link_libraries(wani-worker-pe PRIVATE wani-win32)
target_compile_options(wani-worker-pe PRIVATE /GS- /Zl)
target_link_options(wani-worker-pe PRIVATE /NODEFAULTLIB /ENTRY:wani_pe_start /MANIFEST:NO
    /STACK:8388608,8388608 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT)
if(BUILD_TESTING)
    wani_native_application(machine-guest tests/machine-guest.c)
    add_test(NAME machine_native_guest COMMAND "${WANI_NATIVE_PWSH}" -File
        "${PROJECT_SOURCE_DIR}/tests/machine.ps1" -BuildDirectory "${PROJECT_BINARY_DIR}")
    set_tests_properties(machine_native_guest PROPERTIES TIMEOUT 90)
    add_test(NAME native_pe_inspector COMMAND "${WANI_NATIVE_PYTHON}"
        "${PROJECT_SOURCE_DIR}/tests/native-pe-inspector.py")
    wani_native_application(native-virtual-tests tests/native-virtual.c)
    add_test(NAME native_virtual_dlls COMMAND wani run-pe "$<TARGET_FILE:native-virtual-tests>")
    set_tests_properties(native_virtual_dlls PROPERTIES TIMEOUT 30)
    add_test(NAME native_package COMMAND "${WANI_NATIVE_PYTHON}"
        "${PROJECT_SOURCE_DIR}/sdk/native-pe.py" --runtime "${PROJECT_BINARY_DIR}/wine" --verify-package)
    add_test(NAME native_whoami COMMAND "${WANI_NATIVE_PWSH}" -File
        "${PROJECT_SOURCE_DIR}/tests/native-whoami.ps1" -BuildDirectory "${PROJECT_BINARY_DIR}")
    set_tests_properties(native_whoami PROPERTIES TIMEOUT 90)
    add_test(NAME native_package_identity COMMAND "${WANI_NATIVE_PWSH}" -File
        "${PROJECT_SOURCE_DIR}/tests/native-package.ps1" -BuildDirectory "${PROJECT_BINARY_DIR}")
    set_tests_properties(native_package_identity PROPERTIES TIMEOUT 60)
    add_executable(native-identity "${PROJECT_SOURCE_DIR}/tests/native-identity.c")
    target_compile_options(native-identity PRIVATE /O2 /GS- /Zl /wd4055 /wd4054)
    target_link_options(native-identity PRIVATE /NODEFAULTLIB /ENTRY:pe_start /MANIFEST:NO)
    target_link_libraries(native-identity PRIVATE mincore kernel32 "${PROJECT_BINARY_DIR}/ntdll_crt.lib")
    add_test(NAME native_identity COMMAND wani run-pe "$<TARGET_FILE:native-identity>")
    set_tests_properties(native_identity PROPERTIES TIMEOUT 30)
    add_test(NAME sdk_architecture COMMAND "${WANI_NATIVE_PYTHON}"
        "${PROJECT_SOURCE_DIR}/tests/sdk-architecture.py" --generated "${WANI_NATIVE_SDK}/generated")
    add_test(NAME native_crt COMMAND "${WANI_NATIVE_PWSH}" -File "${PROJECT_SOURCE_DIR}/tests/crt.ps1"
        -BuildDirectory "${PROJECT_BINARY_DIR}" -Backends "wani-native,wani-native-pe")
    set_tests_properties(native_crt PROPERTIES TIMEOUT 180)
    wani_native_application(native-sdk-test tests/native-sdk.c)
    target_compile_definitions(native-sdk-test PRIVATE WANI_TEST_NATIVE)
    wani_native_application(crt-wani tests/crt.c)
    set_target_properties(crt-wani PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
    target_compile_definitions(crt-wani PRIVATE _CRT_SECURE_NO_WARNINGS)
    wani_native_application(control-events-wani tests/control-events.c)
    add_executable(control-events-pe "${PROJECT_SOURCE_DIR}/tests/control-events.c")
    set_property(TARGET control-events-pe PROPERTY MSVC_RUNTIME_LIBRARY MultiThreadedDLL)
    target_compile_options(control-events-pe PRIVATE /GS-)
    add_executable(crt-pe "${PROJECT_SOURCE_DIR}/tests/crt.c")
    set_target_properties(crt-pe PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
    set_property(TARGET crt-pe PROPERTY MSVC_RUNTIME_LIBRARY MultiThreadedDLL)
    target_compile_definitions(crt-pe PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(crt-pe PRIVATE /GS-)
    add_library(native-pe-companion SHARED "${PROJECT_SOURCE_DIR}/tests/native-pe-companion.c"
        "${PROJECT_SOURCE_DIR}/tests/native-pe-companion.def")
    target_compile_options(native-pe-companion PRIVATE /GS- /Zl)
    target_link_options(native-pe-companion PRIVATE /NODEFAULTLIB /ENTRY:DllMain /MANIFEST:NO)
    target_link_libraries(native-pe-companion PRIVATE mincore)
    add_executable(native-pe-test "${PROJECT_SOURCE_DIR}/tests/native-pe.c")
    target_compile_options(native-pe-test PRIVATE /GS- /Zl)
    target_link_options(native-pe-test PRIVATE /NODEFAULTLIB /ENTRY:pe_start /INCLUDE:_tls_used /MANIFEST:NO)
    target_link_libraries(native-pe-test PRIVATE native-pe-companion mincore ntdll ucrt)
    add_executable(native-pe-delay "${PROJECT_SOURCE_DIR}/tests/native-pe.c")
    target_compile_definitions(native-pe-delay PRIVATE WANI_TEST_DELAY)
    target_compile_options(native-pe-delay PRIVATE /GS- /Zl)
    target_link_options(native-pe-delay PRIVATE /NODEFAULTLIB /ENTRY:pe_start /INCLUDE:_tls_used /MANIFEST:NO
        /DELAYLOAD:native-pe-companion.dll /BASE:0x180000000)
    target_link_libraries(native-pe-delay PRIVATE native-pe-companion mincore ntdll ucrt)
    add_executable(native-pe-process "${PROJECT_SOURCE_DIR}/tests/native-pe-process.c")
    target_compile_options(native-pe-process PRIVATE /GS- /Zl)
    target_link_options(native-pe-process PRIVATE /NODEFAULTLIB /ENTRY:pe_start /MANIFEST:NO)
    target_link_libraries(native-pe-process PRIVATE mincore)
    add_executable(native-drive "${PROJECT_SOURCE_DIR}/tests/native-drive.c")
    target_compile_options(native-drive PRIVATE /O2 /GS- /Zl /wd4055 /wd4054)
    target_link_options(native-drive PRIVATE /NODEFAULTLIB /ENTRY:pe_start /MANIFEST:NO)
    target_link_libraries(native-drive PRIVATE mincore)
    add_test(NAME native_drive COMMAND "${WANI_NATIVE_PWSH}" -File
        "${PROJECT_SOURCE_DIR}/tests/native-drive.ps1" -BuildDirectory "${PROJECT_BINARY_DIR}")
    set_tests_properties(native_drive PROPERTIES TIMEOUT 120)
    wani_native_application(native-console-title tests/console-title.c)
    add_executable(console-title-host "${PROJECT_SOURCE_DIR}/tests/console.cpp")
    target_include_directories(console-title-host PRIVATE "${PROJECT_SOURCE_DIR}/src")
    target_compile_options(console-title-host PRIVATE /EHsc)
    add_test(NAME console_titles COMMAND console-title-host --titles
        "${PROJECT_SOURCE_DIR}/tests/console-title.ps1" "${PROJECT_BINARY_DIR}")
    set_tests_properties(console_titles PROPERTIES TIMEOUT 90)
    add_test(NAME console_title_shell COMMAND console-title-host --shell
        "$<TARGET_FILE:wani>" "$ENV{ComSpec}")
    set_tests_properties(console_title_shell PROPERTIES TIMEOUT 20)
    add_executable(native-pe-seh "${PROJECT_SOURCE_DIR}/tests/native-pe-seh.c")
    target_compile_options(native-pe-seh PRIVATE /GS- /Zl)
    target_link_options(native-pe-seh PRIVATE /NODEFAULTLIB /ENTRY:pe_start /MANIFEST:NO)
    target_link_libraries(native-pe-seh PRIVATE mincore "${PROJECT_BINARY_DIR}/ntdll_crt.lib")
    add_custom_command(OUTPUT "${PROJECT_BINARY_DIR}/native-pe-setjmp.lib"
        COMMAND lib.exe /nologo /machine:x64 "/def:${PROJECT_SOURCE_DIR}/tests/native-pe-setjmp.def"
            "/out:${PROJECT_BINARY_DIR}/native-pe-setjmp.lib"
        DEPENDS "${PROJECT_SOURCE_DIR}/tests/native-pe-setjmp.def" VERBATIM)
    add_executable(native-pe-setjmp "${PROJECT_SOURCE_DIR}/tests/native-pe-setjmp.c"
        "${PROJECT_BINARY_DIR}/native-pe-setjmp.lib")
    target_compile_options(native-pe-setjmp PRIVATE /O2 /GS- /Zl)
    target_link_options(native-pe-setjmp PRIVATE /NODEFAULTLIB /ENTRY:pe_start /MANIFEST:NO)
    target_link_libraries(native-pe-setjmp PRIVATE mincore "${PROJECT_BINARY_DIR}/ntdll_crt.lib"
        "${PROJECT_BINARY_DIR}/native-pe-setjmp.lib")
    add_executable(native-pe-runtime "${PROJECT_SOURCE_DIR}/tests/native-pe-runtime.c")
    target_compile_options(native-pe-runtime PRIVATE /O2 /GS- /Zl /wd4055 /wd4054)
    target_link_options(native-pe-runtime PRIVATE /NODEFAULTLIB /ENTRY:pe_start /MANIFEST:NO)
    target_link_libraries(native-pe-runtime PRIVATE mincore)
    add_custom_command(OUTPUT "${PROJECT_BINARY_DIR}/native-pe-cxx.lib"
        COMMAND lib.exe /nologo /machine:x64 "/def:${PROJECT_SOURCE_DIR}/tests/native-pe-cxx.def"
            "/out:${PROJECT_BINARY_DIR}/native-pe-cxx.lib"
        DEPENDS "${PROJECT_SOURCE_DIR}/tests/native-pe-cxx.def" VERBATIM)
    add_library(native-pe-cxx-bridge OBJECT "${PROJECT_SOURCE_DIR}/tests/native-pe-cxx-bridge.cpp")
    target_compile_options(native-pe-cxx-bridge PRIVATE /O2 /GS- /Zl /EHs /EHc- /GR- /d2FH4-)
    add_library(native-pe-cxx-typeinfo OBJECT "${PROJECT_SOURCE_DIR}/tests/native-pe-cxx-typeinfo.cpp")
    target_compile_options(native-pe-cxx-typeinfo PRIVATE /O2 /GS- /Zl /EHs /EHc- /GR- /Zc:sizedDealloc-)
    add_library(native-pe-cxx-companion SHARED "${PROJECT_SOURCE_DIR}/tests/native-pe-cxx-companion.cpp"
        "${PROJECT_BINARY_DIR}/native-pe-cxx.lib" "$<TARGET_OBJECTS:native-pe-cxx-typeinfo>")
    target_compile_options(native-pe-cxx-companion PRIVATE /O2 /GS- /Zl /EHs /EHc- /GR-)
    target_link_options(native-pe-cxx-companion PRIVATE /NODEFAULTLIB /NOENTRY /MANIFEST:NO)
    target_link_libraries(native-pe-cxx-companion PRIVATE mincore "${PROJECT_BINARY_DIR}/native-pe-cxx.lib")
    foreach(version IN ITEMS 3 4)
        add_executable(native-pe-cxx${version} "${PROJECT_SOURCE_DIR}/tests/native-pe-cxx.cpp"
            "${PROJECT_BINARY_DIR}/native-pe-cxx.lib" "$<TARGET_OBJECTS:native-pe-cxx-bridge>"
            "$<TARGET_OBJECTS:native-pe-cxx-typeinfo>")
        target_compile_options(native-pe-cxx${version} PRIVATE /O2 /GS- /Zl /EHs /EHc- /GR-)
        if(version EQUAL 3)
            target_compile_options(native-pe-cxx${version} PRIVATE /d2FH4-)
        endif()
        target_link_options(native-pe-cxx${version} PRIVATE /NODEFAULTLIB /ENTRY:pe_start /MANIFEST:NO
            /INCLUDE:_tls_used)
        target_link_libraries(native-pe-cxx${version} PRIVATE mincore native-pe-cxx-companion "${PROJECT_BINARY_DIR}/native-pe-cxx.lib")
        add_test(NAME native_cxx${version} COMMAND "${WANI_NATIVE_PWSH}" -File
            "${PROJECT_SOURCE_DIR}/tests/native-cxx.ps1" -BuildDirectory "${PROJECT_BINARY_DIR}"
            -Image "$<TARGET_FILE:native-pe-cxx${version}>")
        set_tests_properties(native_cxx${version} PROPERTIES TIMEOUT 30)
    endforeach()
    add_executable(native-mui "${PROJECT_SOURCE_DIR}/tests/native-mui.c")
    target_compile_options(native-mui PRIVATE /O2 /GS- /Zl)
    target_link_options(native-mui PRIVATE /NODEFAULTLIB /ENTRY:pe_start /MANIFEST:NO)
    target_link_libraries(native-mui PRIVATE mincore)
    add_test(NAME native_mui COMMAND "${WANI_NATIVE_PWSH}" -File
        "${PROJECT_SOURCE_DIR}/tests/native-mui.ps1" -BuildDirectory "${PROJECT_BINARY_DIR}")
    set_tests_properties(native_mui PROPERTIES TIMEOUT 90)
    add_executable(native-pe-missing "${PROJECT_SOURCE_DIR}/tests/native-pe-missing.c")
    target_compile_options(native-pe-missing PRIVATE /GS- /Zl)
    target_link_options(native-pe-missing PRIVATE /NODEFAULTLIB /ENTRY:pe_start /MANIFEST:NO)
    add_custom_command(OUTPUT "${PROJECT_BINARY_DIR}/native-pe-missing.lib"
        COMMAND lib.exe /nologo /machine:x64 "/def:${PROJECT_SOURCE_DIR}/tests/native-pe-missing.def"
            "/out:${PROJECT_BINARY_DIR}/native-pe-missing.lib"
        DEPENDS "${PROJECT_SOURCE_DIR}/tests/native-pe-missing.def" VERBATIM)
    target_sources(native-pe-missing PRIVATE "${PROJECT_BINARY_DIR}/native-pe-missing.lib")
    target_link_libraries(native-pe-missing PRIVATE "${PROJECT_BINARY_DIR}/native-pe-missing.lib")
endif()
