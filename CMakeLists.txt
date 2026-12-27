cmake_minimum_required(VERSION 3.25)
project(WANI VERSION 0.3.0 LANGUAGES C CXX ASM_MASM)
set(CMAKE_SKIP_INSTALL_RULES TRUE)
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
if(NOT WIN32 OR NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "WANI requires Windows x64 and MSVC")
endif()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
add_custom_command(OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/ntdll_crt.lib"
    COMMAND lib.exe /nologo /machine:x64 "/def:${CMAKE_CURRENT_SOURCE_DIR}/src/host/windows/ntdll_crt.def"
        "/out:${CMAKE_CURRENT_BINARY_DIR}/ntdll_crt.lib"
    DEPENDS src/host/windows/ntdll_crt.def VERBATIM)
set_source_files_properties(src/host/windows/bootstrap.cpp PROPERTIES COMPILE_OPTIONS /GS-)
# SEH remains in leaf access helpers and must not merge into protected callers.
set_source_files_properties(src/host/windows/memory_access.cpp PROPERTIES COMPILE_OPTIONS "/GS-;/GL-")
function(wani_native_worker target entry)
    add_executable(${target} "${entry}" src/host/windows/bootstrap.cpp
        src/host/windows/security.asm src/host/windows/nt_support.cpp src/host/windows/worker.cpp
        src/host/windows/channel.cpp "${CMAKE_CURRENT_BINARY_DIR}/ntdll_crt.lib")
    target_include_directories(${target} PRIVATE src)
    target_compile_definitions(${target} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX "WANI_NOINLINE=__declspec(noinline)")
    target_compile_options(${target} PRIVATE "$<$<COMPILE_LANGUAGE:C,CXX>:/O2;/Zl;/Gy;/GL;/GR-;/utf-8>")
    target_link_libraries(${target} PRIVATE ntdll "${CMAKE_CURRENT_BINARY_DIR}/ntdll_crt.lib")
    target_link_options(${target} PRIVATE /NODEFAULTLIB /ENTRY:worker_entry /SUBSYSTEM:NATIVE
        /OPT:REF /LTCG /STACK:8388608,8388608 /MAP /BASE:0x10000000000 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT)
endfunction()
set(WANI_WORKER_SOURCES src/worker/main.cpp src/worker/pal.cpp src/worker/transport.cpp)
wani_native_worker(wani-worker "${WANI_WORKER_SOURCES}")
target_sources(wani-worker PRIVATE src/worker/wasm.cpp)
find_program(CARGO_EXECUTABLE cargo REQUIRED)
if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/wasmtime/crates/wasmtime/Cargo.toml")
    message(FATAL_ERROR "Initialize the Wasmtime fork with git submodule update --init")
endif()
set(WANI_AOT_LIBRARY "${CMAKE_CURRENT_BINARY_DIR}/cargo-worker/release/wani_aot_worker.lib")
set(WANI_STANDARD_LIBRARY "${CMAKE_CURRENT_BINARY_DIR}/cargo-standard/release/wani_aot_worker.lib")
set(WANI_AOT_COMPILER "${CMAKE_CURRENT_BINARY_DIR}/cargo-aot/release/wani-aot.exe")
add_custom_target(wani_aot_tools
    COMMAND "${CARGO_EXECUTABLE}" build --locked --release -j 4 --manifest-path
        "${CMAKE_CURRENT_SOURCE_DIR}/engine/worker/Cargo.toml" --target-dir "${CMAKE_CURRENT_BINARY_DIR}/cargo-worker"
    COMMAND "${CARGO_EXECUTABLE}" build --locked --release -j 4 --manifest-path
        "${CMAKE_CURRENT_SOURCE_DIR}/engine/Cargo.toml" --target-dir "${CMAKE_CURRENT_BINARY_DIR}/cargo-aot"
    COMMAND "${CARGO_EXECUTABLE}" build --locked --release -j 4 --no-default-features --features standard --manifest-path
        "${CMAKE_CURRENT_SOURCE_DIR}/engine/worker/Cargo.toml" --target-dir "${CMAKE_CURRENT_BINARY_DIR}/cargo-standard"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${WANI_AOT_COMPILER}" "${CMAKE_CURRENT_BINARY_DIR}/wani-aot.exe"
    BYPRODUCTS "${WANI_AOT_LIBRARY}" "${WANI_STANDARD_LIBRARY}" "${CMAKE_CURRENT_BINARY_DIR}/wani-aot.exe" VERBATIM)
target_sources(wani-worker PRIVATE src/host/windows/aot_platform.cpp src/host/windows/vm.cpp src/host/windows/memory_access.cpp)
target_link_libraries(wani-worker PRIVATE "${WANI_AOT_LIBRARY}")
add_dependencies(wani-worker wani_aot_tools)
function(wani_standard_worker target runtime)
    add_executable(${target} ${WANI_WORKER_SOURCES} src/worker/wasm.cpp src/host/windows/standard_startup.cpp
        src/host/windows/worker.cpp src/host/windows/channel.cpp src/host/windows/aot_platform.cpp src/host/windows/vm.cpp src/host/windows/memory_access.cpp)
    target_include_directories(${target} PRIVATE src)
    target_compile_definitions(${target} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX WANI_STANDARD_RUNTIME "WANI_NOINLINE=__declspec(noinline)")
    target_compile_options(${target} PRIVATE /O2 /utf-8)
    target_link_libraries(${target} PRIVATE "${runtime}" ntdll ws2_32 userenv bcrypt)
    target_link_options(${target} PRIVATE /STACK:8388608,8388608 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT)
endfunction()
wani_standard_worker(wani-worker32 "${WANI_STANDARD_LIBRARY}")
add_dependencies(wani-worker32 wani_aot_tools)
set(WANI_WASM3_DIR "" CACHE PATH "Prebuilt WANI wasm3 package directory")
if(WANI_WASM3_DIR)
    if(NOT EXISTS "${WANI_WASM3_DIR}/lib/wani-wasm3.lib" OR NOT EXISTS "${WANI_WASM3_DIR}/include/wani_wasm3.h")
        message(FATAL_ERROR "WANI_WASM3_DIR must point to a package built with tools/wasm3-package")
    endif()
    wani_standard_worker(wani-worker32-st-wasm3 "${WANI_WASM3_DIR}/lib/wani-wasm3.lib")
    target_sources(wani-worker32-st-wasm3 PRIVATE src/worker/wasm3.cpp)
    target_include_directories(wani-worker32-st-wasm3 PRIVATE "${WANI_WASM3_DIR}/include")
endif()
add_library(wani_files STATIC src/broker/async.cpp src/host/windows/async.cpp src/broker/files.cpp src/broker/namespace.cpp src/host/windows/streams.cpp src/host/windows/files.cpp src/host/windows/object.cpp)
target_include_directories(wani_files PUBLIC src)
target_compile_definitions(wani_files PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(wani_files PRIVATE /W4 /WX /utf-8 /permissive- /EHsc /O2 /GL)
target_link_libraries(wani_files PUBLIC ntdll)
add_executable(wani src/broker/session.cpp src/broker/children.cpp src/broker/objects.cpp src/broker/pipes.cpp src/broker/alpc.cpp src/broker/processes.cpp src/host/windows/cli.cpp
    src/host/windows/process.cpp src/host/windows/aot_cache.cpp src/host/windows/text.cpp src/host/windows/registry.cpp)
target_link_libraries(wani PRIVATE wani_files advapi32 bcrypt mincore userenv crypt32 shell32 ole32)
target_compile_options(wani PRIVATE /W4 /WX /utf-8 /permissive- /EHsc /O2 /GL)
target_link_options(wani PRIVATE /LTCG)
add_dependencies(wani wani-worker wani-worker32)
include(CTest)
option(WANI_BUILD_BENCHMARKS "Build native comparison and process-tree measurement tools" OFF)
if(WANI_BUILD_BENCHMARKS)
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/performance-build.json" CONTENT
        "{\"schema\":1,\"cmake\":\"${CMAKE_VERSION}\",\"c_compiler\":\"${CMAKE_C_COMPILER_ID}\",\"c_version\":\"${CMAKE_C_COMPILER_VERSION}\",\"configuration\":\"$<CONFIG>\",\"project\":\"${PROJECT_VERSION}\"}\n")
    add_executable(wani-workloads-native benchmarks/workloads.c)
    target_compile_options(wani-workloads-native PRIVATE /W4 /WX /utf-8 /O2)
    target_link_libraries(wani-workloads-native PRIVATE mincore)
    add_executable(wani-native-benchmark benchmarks/native.cpp benchmarks/abi-uppercase.c)
    set_target_properties(wani-native-benchmark wani-workloads-native PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
    target_link_libraries(wani-native-benchmark PRIVATE wani_files)
    target_compile_options(wani-native-benchmark PRIVATE /W4 /WX /utf-8 /EHsc)
    add_executable(wani-measure benchmarks/measure.cpp)
    target_link_libraries(wani-measure PRIVATE wani_files)
    target_compile_options(wani-measure PRIVATE /W4 /WX /utf-8 /EHsc)
endif()
if(BUILD_TESTING)
    find_program(PWSH_EXECUTABLE pwsh REQUIRED)
    add_executable(wani_text_tests tests/text-service.cpp src/host/windows/text.cpp)
    target_include_directories(wani_text_tests PRIVATE src)
    target_compile_definitions(wani_text_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
    target_compile_options(wani_text_tests PRIVATE /W4 /WX /utf-8 /EHsc)
    add_test(NAME text_service COMMAND wani_text_tests)
    find_program(DUMPBIN_EXECUTABLE dumpbin REQUIRED)
    foreach(case IN ITEMS valid invalid)
        add_executable(cookie_${case} tests/security-cookie.cpp src/host/windows/security.asm)
        target_compile_options(cookie_${case} PRIVATE "$<$<COMPILE_LANGUAGE:CXX>:/GS-;/Zl>")
        target_link_libraries(cookie_${case} PRIVATE ntdll)
        target_link_options(cookie_${case} PRIVATE /NODEFAULTLIB /ENTRY:test_entry)
    endforeach()
    target_compile_definitions(cookie_invalid PRIVATE WANI_COOKIE_FAILURE)
    add_test(NAME stack_cookie COMMAND "${PWSH_EXECUTABLE}" -File
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/security-cookie.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
    set_tests_properties(stack_cookie PROPERTIES TIMEOUT 25)
    add_test(NAME worker_dependencies COMMAND "${PWSH_EXECUTABLE}" -File
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/worker-dependencies.ps1"
        -Worker "$<TARGET_FILE:wani-worker>" -Map "${CMAKE_CURRENT_BINARY_DIR}/wani-worker.map"
        -Dumpbin "${DUMPBIN_EXECUTABLE}")
    add_executable(wani_file_tests tests/files.cpp)
    target_link_libraries(wani_file_tests PRIVATE wani_files)
    target_compile_options(wani_file_tests PRIVATE /W4 /WX /utf-8 /permissive- /EHsc)
    add_test(NAME file_authority COMMAND wani_file_tests)
    add_executable(wani_registry_tests tests/registry.cpp src/host/windows/registry.cpp)
    target_include_directories(wani_registry_tests PRIVATE src)
    target_compile_definitions(wani_registry_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
    target_compile_options(wani_registry_tests PRIVATE /W4 /WX /utf-8 /permissive- /EHsc)
    target_link_libraries(wani_registry_tests PRIVATE ntdll advapi32 ole32)
    add_test(NAME registry_broker COMMAND wani_registry_tests)
    add_executable(wani_object_tests tests/objects.cpp src/broker/objects.cpp src/broker/pipes.cpp src/broker/alpc.cpp)
    target_link_libraries(wani_object_tests PRIVATE wani_files)
    target_include_directories(wani_object_tests PRIVATE src)
    target_compile_options(wani_object_tests PRIVATE /W4 /WX /utf-8 /permissive- /EHsc)
    add_test(NAME object_authority COMMAND wani_object_tests)
    add_executable(wani_process_tests tests/processes.cpp src/broker/processes.cpp src/host/windows/process.cpp)
    target_link_libraries(wani_process_tests PRIVATE wani_files advapi32 bcrypt mincore userenv shell32)
    target_compile_options(wani_process_tests PRIVATE /W4 /WX /utf-8 /permissive- /EHsc)
    add_test(NAME process_registry COMMAND wani_process_tests)
    set_tests_properties(process_registry PROPERTIES TIMEOUT 20)
    add_executable(wani_mount_tests tests/mounts.cpp)
    target_link_libraries(wani_mount_tests PRIVATE wani_files)
    target_compile_options(wani_mount_tests PRIVATE /W4 /WX /utf-8 /permissive- /EHsc)
    add_test(NAME mount_namespace COMMAND wani_mount_tests)
    set_tests_properties(file_authority PROPERTIES TIMEOUT 30)
    wani_native_worker(wani_worker_probe tests/worker-sandbox.cpp)
    target_sources(wani_worker_probe PRIVATE src/host/windows/vm.cpp src/host/windows/memory_access.cpp)
    target_compile_definitions(wani_worker_probe PRIVATE WANI_SANDBOX_WORKER)
    set_target_properties(wani_worker_probe PROPERTIES OUTPUT_NAME wani-worker
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/sandbox")
    add_executable(wani_sandbox_tests tests/worker-sandbox.cpp src/host/windows/process.cpp)
    set_target_properties(wani_sandbox_tests PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/sandbox")
    target_link_libraries(wani_sandbox_tests PRIVATE wani_files advapi32 bcrypt mincore userenv shell32)
    target_compile_options(wani_sandbox_tests PRIVATE /W4 /WX /utf-8 /permissive- /EHsc)
    add_dependencies(wani_sandbox_tests wani_worker_probe)
    add_test(NAME worker_sandbox COMMAND wani_sandbox_tests)
    add_executable(wani_worker32_probe tests/worker-sandbox.cpp src/host/windows/standard_startup.cpp
        src/host/windows/worker.cpp src/host/windows/channel.cpp src/host/windows/vm.cpp src/host/windows/memory_access.cpp)
    target_include_directories(wani_worker32_probe PRIVATE src)
    target_compile_definitions(wani_worker32_probe PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX
        WANI_SANDBOX_WORKER WANI_STANDARD_RUNTIME "WANI_NOINLINE=__declspec(noinline)")
    target_link_libraries(wani_worker32_probe PRIVATE ntdll)
    set_target_properties(wani_worker32_probe PROPERTIES OUTPUT_NAME wani-worker32
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/sandbox")
    add_dependencies(wani_sandbox_tests wani_worker32_probe)
    set_tests_properties(worker_sandbox PROPERTIES TIMEOUT 25)
    add_executable(wani_vm_tests tests/vm.cpp src/host/windows/vm.cpp src/host/windows/memory_access.cpp)
    target_include_directories(wani_vm_tests PRIVATE src)
    target_compile_definitions(wani_vm_tests PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
    target_link_libraries(wani_vm_tests PRIVATE ntdll)
    target_compile_options(wani_vm_tests PRIVATE /W4 /WX /utf-8 /permissive- /EHsc)
    add_test(NAME native_virtual_memory COMMAND wani_vm_tests)
    set_tests_properties(native_virtual_memory PROPERTIES TIMEOUT 25)
endif()
set(WASI_SDK_DIR "" CACHE PATH "Windows WASI SDK installation")
if(BUILD_TESTING AND WASI_SDK_DIR)
    wani_native_worker(wani_aot_probe tests/aot-worker.cpp)
    target_sources(wani_aot_probe PRIVATE src/host/windows/aot_platform.cpp src/host/windows/vm.cpp src/host/windows/memory_access.cpp)
    target_compile_definitions(wani_aot_probe PRIVATE WANI_AOT_TEST_WORKER)
    target_link_libraries(wani_aot_probe PRIVATE "${WANI_AOT_LIBRARY}")
    add_custom_target(wani_aot_test_compiler
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/aot-worker"
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${WANI_AOT_COMPILER}" "${CMAKE_CURRENT_BINARY_DIR}/aot-worker/wani-aot.exe"
        DEPENDS wani_aot_tools VERBATIM)
    add_dependencies(wani_aot_probe wani_aot_test_compiler)
    set_target_properties(wani_aot_probe PROPERTIES OUTPUT_NAME wani-worker
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/aot-worker")
    add_executable(wani_aot_tests tests/aot-worker.cpp src/host/windows/process.cpp)
    set_target_properties(wani_aot_tests PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/aot-worker")
    target_link_libraries(wani_aot_tests PRIVATE wani_files advapi32 bcrypt mincore userenv shell32)
    target_compile_options(wani_aot_tests PRIVATE /W4 /WX /utf-8 /permissive- /EHsc)
    add_dependencies(wani_aot_tests wani_aot_probe)
    add_test(NAME aot_worker COMMAND "${PWSH_EXECUTABLE}" -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/aot-worker.ps1"
        -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}")
    set_tests_properties(aot_worker PROPERTIES TIMEOUT 60)
    add_test(NAME console_event_grants COMMAND wani_aot_tests --console-events)
    set_tests_properties(console_event_grants PROPERTIES TIMEOUT 15)
    add_test(NAME aot_worker_dependencies COMMAND "${PWSH_EXECUTABLE}" -File
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/worker-dependencies.ps1" -Worker "$<TARGET_FILE:wani_aot_probe>"
        -Map "${CMAKE_CURRENT_BINARY_DIR}/aot-worker/wani-worker.map" -Dumpbin "${DUMPBIN_EXECUTABLE}")
endif()
if(WASI_SDK_DIR)
    set(WANI_CLANG_EXECUTABLE "$ENV{WANI_CLANG}" CACHE FILEPATH "WANI LLP64 Clang compiler for the wasm64 SDK")
    set(WANI_WINE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/wine" CACHE PATH "Pinned WINE source checkout")
    if(NOT EXISTS "${WANI_WINE_DIR}/dlls/kernelbase/file.c" OR NOT EXISTS "${WANI_WINE_DIR}/dlls/kernelbase/volume.c"
        OR NOT EXISTS "${WANI_WINE_DIR}/dlls/kernelbase/memory.c" OR NOT EXISTS "${WANI_WINE_DIR}/dlls/kernelbase/process.c"
        OR NOT EXISTS "${WANI_WINE_DIR}/dlls/kernelbase/sync.c" OR NOT EXISTS "${WANI_WINE_DIR}/dlls/kernelbase/path.c"
        OR NOT EXISTS "${WANI_WINE_DIR}/dlls/kernelbase/string.c"
        OR NOT EXISTS "${WANI_WINE_DIR}/dlls/bcryptprimitives/main.c")
        message(FATAL_ERROR "Initialize the WINE submodule with git submodule update --init")
    endif()
    find_program(PWSH_EXECUTABLE pwsh REQUIRED)
    file(GLOB WANI_GUEST_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/guest/*")
    file(GLOB WANI_WINE_NLS CONFIGURE_DEPENDS "${WANI_WINE_DIR}/nls/*.nls")
    file(GLOB WANI_WINE_PATCHES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/patches/wine/*.patch")
    set(wine_patch_manifest "${CMAKE_CURRENT_BINARY_DIR}/wine-patches.txt")
    file(GENERATE OUTPUT "${wine_patch_manifest}" CONTENT "$<JOIN:${WANI_WINE_PATCHES},\n>\n")
    set(WANI_WIN32_APPLICATIONS uppercase win32-tests win32-policy commandline streams
        file-operations nt-files nt-compat directory nt-directory directory-policy scan crt control-events)
    foreach(width IN ITEMS 32 64)
        set(sdk_output "${CMAKE_CURRENT_BINARY_DIR}/win${width}")
        set(guest_outputs "${sdk_output}/sdk/lib/wani-win32.a"
            "${sdk_output}/sdk/c-abi.txt"
            "${sdk_output}/sdk/lib/wani-compiler-rt.a"
            "${sdk_output}/sdk/pe-exports.json" "${sdk_output}/sdk/include/wani-pe.h")
        foreach(application IN LISTS WANI_WIN32_APPLICATIONS)
            list(APPEND guest_outputs "${sdk_output}/${application}.wasm")
        endforeach()
        add_custom_command(OUTPUT ${guest_outputs}
            COMMAND "${PWSH_EXECUTABLE}" -File "${CMAKE_CURRENT_SOURCE_DIR}/scripts/build-win32.ps1"
                -WineDirectory "${WANI_WINE_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}"
                -OutputDirectory "${sdk_output}" -AddressBits ${width} -ClangExecutable "${WANI_CLANG_EXECUTABLE}"
            DEPENDS ${WANI_GUEST_SOURCES} ${WANI_WINE_NLS} ${WANI_WINE_PATCHES} "${wine_patch_manifest}"
                guest/modules.inc sdk/pe/exports.inc sdk/pe/catalog.c sdk/pe/api.h sdk/pe/discover.py sdk/pe/bridge.zig sdk/pe/policy.json sdk/guest-sources.txt sdk/crt-sources.txt sdk/embed-nls.py
                scripts/build-win32.ps1 scripts/prepare-wine.ps1 scripts/compile-win32.ps1
                src/common/guest_abi.h src/common/pal_binding.h src/common/file_modes.h src/common/text_service.h src/common/registry_service.h tests/win32-check.h
                examples/win32/uppercase.c tests/win32.c tests/win32-policy.c tests/commandline.c tests/streams.c
                tests/file-operations.c tests/nt-files.c tests/nt-compat.c
                tests/directory.c tests/nt-directory.c tests/directory-policy.c examples/win32/scan.c
                tests/crt.c tests/control-events.c tests/pe-auto.c tests/pe-format.c tests/pe-scan.c tests/pe-buffer.c
                "${WANI_WINE_DIR}/dlls/kernelbase/file.c" "${WANI_WINE_DIR}/dlls/kernelbase/volume.c"
                "${WANI_WINE_DIR}/dlls/kernelbase/memory.c" "${WANI_WINE_DIR}/dlls/kernelbase/process.c"
                "${WANI_WINE_DIR}/dlls/kernelbase/sync.c" "${WANI_WINE_DIR}/dlls/kernelbase/path.c"
                "${WANI_WINE_DIR}/dlls/kernelbase/string.c"
                "${WANI_WINE_DIR}/dlls/kernelbase/kernelbase.h" "${WANI_WINE_DIR}/dlls/bcryptprimitives/main.c" VERBATIM)
        add_custom_target(win${width}_guests ALL DEPENDS ${guest_outputs})
    endforeach()
    if(BUILD_TESTING)
        add_executable(uppercase-native examples/win32/uppercase.c)
        add_executable(win32-tests-native tests/win32.c)
        target_link_libraries(win32-tests-native PRIVATE shlwapi)
        add_executable(commandline-native tests/commandline.c)
        target_link_libraries(commandline-native PRIVATE mincore ntdll)
        add_executable(streams-native tests/streams.c)
        target_link_libraries(streams-native PRIVATE mincore)
        add_executable(console-native tests/console.cpp)
        target_include_directories(console-native PRIVATE src)
        target_compile_options(console-native PRIVATE /EHsc)
        add_executable(file-operations-native tests/file-operations.c)
        target_link_libraries(file-operations-native PRIVATE mincore ntdll)
        add_executable(nt-files-native tests/nt-files.c)
        target_link_libraries(nt-files-native PRIVATE mincore bcrypt advapi32)
        add_executable(directory-native tests/directory.c)
        add_executable(nt-directory-native tests/nt-directory.c)
        add_executable(scan-native examples/win32/scan.c)
        add_executable(crt-native tests/crt.c)
        set_target_properties(crt-native PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
        add_executable(shared-file-native tests/shared-file.c)
        target_compile_options(shared-file-native PRIVATE /W4 /WX /utf-8)
        add_test(NAME shared_file COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/shared-file.ps1"
            -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}")
        set_tests_properties(shared_file PROPERTIES TIMEOUT 180)
        add_executable(control-events-native tests/control-events.c)
        add_executable(api-coverage-native tests/api-coverage.c)
        add_executable(activation-context-native tests/activation-context.c)
        add_executable(pipe-messages-native tests/pipe-messages.c)
        add_executable(inherit-process-native tests/inherit-process.c)
        target_link_libraries(inherit-process-native PRIVATE mincore)
        target_compile_options(inherit-process-native PRIVATE /W4 /WX /utf-8)
        add_test(NAME process_inheritance COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/inherit-process.ps1"
            -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}")
        set_tests_properties(process_inheritance PROPERTIES TIMEOUT 120)
        add_test(NAME process_mutants COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/mutant-process.ps1"
            -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}")
        set_tests_properties(process_mutants PROPERTIES TIMEOUT 90)
        add_test(NAME registry_guest COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/registry.ps1"
            -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}")
        set_tests_properties(registry_guest PROPERTIES TIMEOUT 120)
        add_test(NAME multiple_workers COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/multiworker.ps1"
            -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}")
        set_tests_properties(multiple_workers PROPERTIES TIMEOUT 240)
        add_executable(compiler-stall tests/compiler-stall.cpp)
        target_compile_options(compiler-stall PRIVATE /W4 /WX /utf-8 /permissive- /EHsc)
        target_compile_options(pipe-messages-native PRIVATE /W4 /WX /utf-8)
        add_test(NAME pipe_messages COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/pipe-messages.ps1"
            -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}")
        set_tests_properties(pipe_messages PROPERTIES TIMEOUT 90)
        target_compile_options(activation-context-native PRIVATE /W4 /WX /utf-8)
        add_test(NAME activation_context COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/activation-context.ps1"
            -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}")
        set_tests_properties(activation_context PROPERTIES TIMEOUT 60)
        add_test(NAME process_creation COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/process-create.ps1"
            -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}")
        set_tests_properties(process_creation PROPERTIES TIMEOUT 180)
        add_test(NAME native_api_coverage COMMAND api-coverage-native)
        target_compile_options(api-coverage-native PRIVATE /W4 /WX /utf-8)
        target_compile_definitions(crt-native PRIVATE _CRT_SECURE_NO_WARNINGS)
        foreach(target IN ITEMS uppercase-native win32-tests-native commandline-native streams-native console-native file-operations-native nt-files-native directory-native nt-directory-native scan-native crt-native control-events-native)
            set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/win32")
            target_compile_options(${target} PRIVATE /W4 /WX /utf-8)
        endforeach()
        add_test(NAME c_runtime COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/crt.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(c_runtime PROPERTIES TIMEOUT 180)
        add_test(NAME control_events COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/control-events.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(control_events PROPERTIES TIMEOUT 120)
        add_test(NAME win32_application COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/win32.ps1"
            -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -Runtime "$<TARGET_FILE:wani>")
        set_tests_properties(win32_application PROPERTIES TIMEOUT 90)
        foreach(width IN ITEMS 32 64)
            add_test(NAME nt_compat_wasm${width} COMMAND wani run "${CMAKE_CURRENT_BINARY_DIR}/win${width}/nt-compat.wasm")
            set_tests_properties(nt_compat_wasm${width} PROPERTIES TIMEOUT 45)
        endforeach()
        add_test(NAME directory COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/directory.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(directory PROPERTIES TIMEOUT 60)
        add_test(NAME commandline COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/commandline.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(commandline PROPERTIES TIMEOUT 40)
        add_test(NAME streams COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/streams.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(streams PROPERTIES TIMEOUT 50)
        add_test(NAME guest_sdk COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/sdk.ps1"
            -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}" -WasiSdkDirectory "${WASI_SDK_DIR}")
        set_tests_properties(guest_sdk PROPERTIES TIMEOUT 60)
        add_test(NAME wasm64_guest_sdk COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/sdk.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}"
            -WasiSdkDirectory "${WASI_SDK_DIR}" -AddressBits 64)
        set_tests_properties(wasm64_guest_sdk PROPERTIES TIMEOUT 60)
    endif()
    function(wani_abi_guest name source width)
        cmake_parse_arguments(GUEST "" "" "LINK_OPTIONS" ${ARGN})
        add_custom_command(OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/${name}.wasm"
            COMMAND "${WASI_SDK_DIR}/bin/clang.exe" --target=wasm${width} -O2 -ffreestanding -nostdlib
                "-I${CMAKE_CURRENT_SOURCE_DIR}/src" ${GUEST_UNPARSED_ARGUMENTS} -c "${CMAKE_CURRENT_SOURCE_DIR}/${source}"
                -o "${CMAKE_CURRENT_BINARY_DIR}/${name}.o"
            COMMAND "${WASI_SDK_DIR}/bin/wasm-ld.exe" -m wasm${width} --no-entry --export=wani_main --allow-undefined
                --export-memory --global-base=65536 --no-stack-first --initial-memory=262144 ${GUEST_LINK_OPTIONS} "${CMAKE_CURRENT_BINARY_DIR}/${name}.o"
                -o "${CMAKE_CURRENT_BINARY_DIR}/${name}.wasm"
            DEPENDS "${source}" src/common/guest_abi.h src/common/pal_binding.h VERBATIM)
        add_custom_target(${name}_guest ALL DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/${name}.wasm")
    endfunction()
    if(WANI_BUILD_BENCHMARKS)
        wani_abi_guest(abi-benchmark benchmarks/abi-uppercase.c 32)
        wani_abi_guest(abi-benchmark64 benchmarks/abi-uppercase.c 64)
        foreach(width IN ITEMS 32 64)
            add_custom_command(OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/workloads${width}.wasm"
                COMMAND "${PWSH_EXECUTABLE}" -File "${CMAKE_CURRENT_SOURCE_DIR}/scripts/compile-win32.ps1"
                    -SourceFiles "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/workloads.c"
                    -OutputFile "${CMAKE_CURRENT_BINARY_DIR}/workloads${width}.wasm"
                    -WasiSdkDirectory "${WASI_SDK_DIR}" -SdkDirectory "${CMAKE_CURRENT_BINARY_DIR}/win${width}/sdk"
                    -AddressBits ${width}
                DEPENDS benchmarks/workloads.c scripts/compile-win32.ps1
                    "${CMAKE_CURRENT_BINARY_DIR}/win${width}/sdk/lib/wani-win32.a" VERBATIM)
            add_custom_target(workloads${width}_guest ALL DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/workloads${width}.wasm")
            add_dependencies(workloads${width}_guest win${width}_guests)
        endforeach()
        if(BUILD_TESTING)
            add_test(NAME performance_contract COMMAND "${PWSH_EXECUTABLE}" -File
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/performance.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
            set_tests_properties(performance_contract PROPERTIES TIMEOUT 180)
        endif()
    endif()
    if(BUILD_TESTING)
        wani_abi_guest(abi_tests tests/guest.c 32)
        wani_abi_guest(abi_tests64 tests/guest.c 64)
        wani_abi_guest(arguments tests/arguments.c 32)
        wani_abi_guest(argument_limits tests/argument-limits.c 32)
        add_test(NAME arguments COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/arguments.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(arguments PROPERTIES TIMEOUT 25)
        wani_abi_guest(bad_pointer tests/guest.c 32 -DWANI_TEST_BAD_POINTER)
        wani_abi_guest(bad_pointer64 tests/guest.c 64 -DWANI_TEST_BAD_POINTER)
        wani_abi_guest(bad_thread_id_pointer tests/guest.c 32 -DWANI_TEST_BAD_THREAD_ID_POINTER)
        wani_abi_guest(bad_thread_id_pointer64 tests/guest.c 64 -DWANI_TEST_BAD_THREAD_ID_POINTER)
        wani_abi_guest(bad_info_pointer tests/guest.c 32 -DWANI_TEST_BAD_INFO_POINTER)
        wani_abi_guest(bad_directory_pointer tests/guest.c 32 -DWANI_TEST_BAD_DIRECTORY_POINTER)
        wani_abi_guest(bad_random_pointer tests/guest.c 32 -DWANI_TEST_BAD_RANDOM_POINTER)
        wani_abi_guest(spin tests/guest.c 32 -DWANI_TEST_SPIN)
        wani_abi_guest(memory_limit tests/guest.c 32 -DWANI_TEST_MEMORY)
        wani_abi_guest(standard_memory tests/standard-abi.c 32)
        wani_abi_guest(standard_shared_memory tests/standard-abi.c 32 -matomics -mbulk-memory
            LINK_OPTIONS --shared-memory --max-memory=1048576)
        wani_abi_guest(standard_zero tests/standard-zero.S 32)
        add_test(NAME aot_cache COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/aot-cache.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(aot_cache PROPERTIES TIMEOUT 60)
        add_test(NAME large_modules COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/large-modules.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(large_modules PROPERTIES TIMEOUT 60)
        wani_abi_guest(standard_overflow tests/aot-offset.S 32)
        foreach(width IN ITEMS 32 64)
            foreach(operation IN ITEMS copy source fill init)
                set(empty_defines -mbulk-memory)
                set(empty_link_options)
                if(operation STREQUAL source)
                    list(APPEND empty_defines -DEMPTY_COPY_SOURCE)
                elseif(operation STREQUAL fill)
                    list(APPEND empty_defines -DEMPTY_FILL)
                elseif(operation STREQUAL init)
                    list(APPEND empty_defines -DEMPTY_INIT -matomics)
                    # Shared linking emits a passive segment and DataCount.
                    # Its start function initializes and drops that segment.
                    list(APPEND empty_link_options --shared-memory --max-memory=1048576
                        --export=payload --extra-features=atomics,bulk-memory)
                endif()
                wani_abi_guest(empty_${operation}${width} tests/memory-empty.S ${width} ${empty_defines}
                    LINK_OPTIONS ${empty_link_options})
                wani_abi_guest(empty_${operation}_beyond${width} tests/memory-empty.S ${width}
                    ${empty_defines} -DEMPTY_BEYOND LINK_OPTIONS ${empty_link_options})
            endforeach()
        endforeach()
        wani_abi_guest(native_vm64 tests/guest.c 64 -DWANI_TEST_NATIVE_VM)
        wani_abi_guest(unknown_import tests/guest.c 32 -DWANI_TEST_UNKNOWN_IMPORT)
        add_executable(wani_unprivileged_tests tests/unprivileged.cpp)
        target_link_libraries(wani_unprivileged_tests PRIVATE wani_files advapi32)
        target_compile_options(wani_unprivileged_tests PRIVATE /W4 /WX /utf-8 /permissive- /EHsc)
        add_test(NAME unprivileged_runtime COMMAND wani_unprivileged_tests "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(unprivileged_runtime PROPERTIES TIMEOUT 25)
        add_test(NAME runtime COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/runtime.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(runtime PROPERTIES TIMEOUT 60)
        add_test(NAME process_lifecycle COMMAND "${PWSH_EXECUTABLE}" -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/process-lifecycle.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}")
        set_tests_properties(process_lifecycle PROPERTIES TIMEOUT 40)
    endif()
endif()
if(BUILD_TESTING AND WANI_CLANG_EXECUTABLE)
    get_property(wani_tests DIRECTORY PROPERTY TESTS)
    set_property(TEST ${wani_tests} APPEND PROPERTY ENVIRONMENT "WANI_CLANG=${WANI_CLANG_EXECUTABLE}")
endif()
