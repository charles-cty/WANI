// SPDX-License-Identifier: Apache-2.0
#include "broker/session.hpp"
#include "common/guest_abi.h"
#include "handle.hpp"
#include <windows.h>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string_view>
#include <fstream>
#include <sstream>
#include <algorithm>
#ifdef WANI_NATIVE_RUNTIME
#include "native-abi.h"
#endif

namespace {
void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
#ifdef WANI_NATIVE_RUNTIME
void verify_native_package()
{
    wchar_t executable[32768];
    const DWORD length = GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable)));
    check(length && length < std::size(executable), "Cannot locate the native runtime package");
    const auto runtime = std::filesystem::path(executable).parent_path() / L"wine";
    std::ifstream manifest(runtime / L"native-package.sha256");
    std::string identity;
    check(static_cast<bool>(std::getline(manifest, identity)) && identity == WANI_NATIVE_SDK_ID,
        "Native package and broker build identities differ. Rebuild and copy the complete package.");
    std::set<std::string> names;
    std::string digest, name;
    while (manifest >> digest) {
        check(static_cast<bool>(manifest >> name) && digest.size() == 64 &&
            digest.find_first_not_of("0123456789abcdef") == digest.npos && name.size() > 4 &&
            name.substr(name.size() - 4) == ".dll" &&
            name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_.-") == name.npos &&
            names.insert(name).second, "Invalid native package manifest");
        if (wani::host::file_sha256(runtime / name) != digest)
            throw std::runtime_error("Native package file identity mismatch: " + name);
    }
    check(manifest.eof() && !names.empty(), "Invalid native package manifest");
    for (const auto& entry : std::filesystem::directory_iterator(runtime)) {
        if (entry.is_regular_file() && !_wcsicmp(entry.path().extension().c_str(), L".dll"))
            check(names.erase(entry.path().filename().string()) == 1, "Unlisted DLL in the native runtime package");
    }
    check(names.empty(), "Native package DLL is missing");
}
#endif
std::filesystem::path package(const std::filesystem::path& directory, wani::Limits& limits)
{
    std::ifstream manifest(directory / L"package.txt");
    std::string schema;
    check(static_cast<bool>(std::getline(manifest, schema)) && schema == "WANI-PE-PACKAGE 2", "Invalid WANI application package");
    const wchar_t* names[] = {L"program.wasm", L"model.ir", L"translator.exe", L"pe-exports.json", L"tools/zig/zig.exe", L"tools/wasm-ld.exe", L"tools/wasm-opt.exe"};
    std::string model_identity;
    for (unsigned index = 0; index < std::size(names); ++index) {
        std::string expected;
        check(static_cast<bool>(std::getline(manifest, expected)) && expected.size() == 64, "Invalid package identity");
        check(wani::host::file_sha256(directory / names[index]) == expected, "Package component identity mismatch");
        if (index == 1) model_identity = expected;
    }
    std::string abi, trailing;
    check(static_cast<bool>(std::getline(manifest, abi)) && !abi.empty() &&
        abi.find_first_not_of("0123456789") == std::string::npos && !std::getline(manifest, trailing), "Invalid package SDK ABI");
    limits.sdk_abi = std::stoull(abi);
    check(limits.sdk_abi != 0, "Invalid package SDK ABI");
    check(limits.translator.empty() && limits.translation_model.empty(), "A package supplies its own translator and model");
    limits.translator = directory / L"translator.exe";
    limits.translation_model = directory / L"model.ir";
    if (limits.translation_cache.empty()) {
        wchar_t local[32768];
        const auto length = GetEnvironmentVariableW(L"LOCALAPPDATA", local, static_cast<DWORD>(std::size(local)));
        check(length && length < std::size(local), "Cannot locate the translation cache directory");
        limits.translation_cache = std::filesystem::path(local) / L"WANI" / L"translation-v1" / model_identity;
    }
    return directory / L"program.wasm";
}
std::uint64_t positive_integer(std::wstring_view text, std::uint64_t maximum)
{
    if (text.empty()) throw std::invalid_argument("Missing numeric option value");
    std::uint64_t value = 0;
    for (wchar_t character : text) {
        if (character < L'0' || character > L'9') throw std::invalid_argument("Options require positive decimal integers");
        const auto digit = static_cast<unsigned>(character - L'0');
        if (value > (maximum - digit) / 10) throw std::invalid_argument("Option value exceeds its limit");
        value = value * 10 + digit;
    }
    if (!value || value > maximum) throw std::invalid_argument("Option value is outside its range");
    return value;
}
void append_utf8(std::vector<char>& bytes, const wchar_t* value, std::size_t limit, const char* overflow)
{
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, -1, nullptr, 0, nullptr, nullptr);
    check(size > 0, "Guest startup data contains invalid UTF-16");
    check(static_cast<std::size_t>(size) <= limit - bytes.size(), overflow);
    const auto offset = bytes.size();
    bytes.resize(offset + size);
    check(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, -1, bytes.data() + offset, size, nullptr, nullptr) == size,
        "Cannot encode guest startup data");
}
void append(wani::Arguments& arguments, const wchar_t* value)
{
    check(arguments.count < WANI_MAX_ARGUMENTS, "Too many guest arguments");
    append_utf8(arguments.bytes, value, WANI_MAX_ARGUMENT_BYTES, "Guest arguments exceed byte limit");
    ++arguments.count;
}

std::vector<char> encode_environment(const std::vector<const wchar_t*>& entries)
{
    const auto compare = [](std::wstring_view left, std::wstring_view right) {
        return CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
            right.data(), static_cast<int>(right.size()), TRUE) == CSTR_LESS_THAN;
    };
    std::set<std::wstring_view, decltype(compare)> names(compare);
    std::vector<char> bytes;
    for (const auto* entry : entries) {
        const std::wstring_view value(entry);
        const auto separator = value.find(L'=');
        check(separator != 0 && separator != std::wstring_view::npos, "Expected --env NAME=VALUE");
        check(names.insert(value.substr(0, separator)).second, "Duplicate guest environment variable");
        append_utf8(bytes, entry, WANI_MAX_ENVIRONMENT_BYTES - 1, "Guest environment exceeds byte limit");
    }
    if (!bytes.empty()) bytes.push_back('\0');
    return bytes;
}

int machine_command(int argc, wchar_t** argv)
{
    check(argc >= 3, "Expected machine template, probe, validate, effective, or diff");
    const std::wstring_view command = argv[2];
    if (command == L"template" || command == L"probe") {
        check(argc == 3 || (argc == 5 && std::wstring_view(argv[3]) == L"--output"),
            "Expected machine template|probe [--output PATH]");
        wani::MachineProfile profile;
        if (command == L"probe") profile = wani::host::probe_machine();
        else { profile.storage_identity = "scoped"; profile.time_zone = "UTC"; }
        if (argc == 5) {
            std::ostringstream output;
            wani::write_machine(output, profile);
            const auto bytes = output.str();
            wani::UniqueHandle file(CreateFileW(argv[4], GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
            check(static_cast<bool>(file), "Cannot create machine output; the path must not exist");
            DWORD written = 0;
            check(WriteFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) && written == bytes.size(),
                "Cannot write machine output");
        } else wani::write_machine(std::cout, profile);
        return 0;
    }
    if (command == L"diff") {
        check(argc == 5, "Expected machine diff LEFT RIGHT");
        wani::diff_machine(std::cout, wani::load_machine(argv[3]), wani::load_machine(argv[4]));
        return 0;
    }
    check(argc == 4 && (command == L"validate" || command == L"effective"), "Expected machine validate|effective PATH");
    const auto machine = wani::host::resolve_machine(wani::load_machine(argv[3]));
    if (command == L"effective") wani::write_machine(std::cout, machine.profile);
    else std::cout << "Machine profile is supported\n";
    return 0;
}
}

int wmain(int argc, wchar_t** argv)
{
    if (argc >= 2 && std::wstring_view(argv[1]) == L"machine") {
        try { return machine_command(argc, argv); }
        catch (const std::exception& error) { std::cerr << "wani: " << error.what() << '\n'; return 2; }
    }
    if (argc == 2 && std::wstring_view(argv[1]) == L"--version") {
        std::cout << "WANI 0.3.0 (" WANI_ABI_MODULE ")\n";
        return 0;
    }
    const bool compile_only = argc >= 3 && std::wstring_view(argv[1]) == L"compile";
    const bool native = argc >= 3 && std::wstring_view(argv[1]) == L"run-native";
    const bool native_pe = argc >= 3 && std::wstring_view(argv[1]) == L"run-pe";
    // Report loader failures through the broker instead of an interactive system dialog.
    if (native || native_pe) SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    if (!compile_only && !native && !native_pe && (argc < 3 || std::wstring_view(argv[1]) != L"run")) {
        std::cerr << "Usage: wani run <module.wasm|package-directory> [--mount GUEST HOST | --mount-ro GUEST HOST] [--cwd GUEST] [options] [-- arguments...]\n"
            "       wani run-native <x64-application.exe> [options] [-- arguments...]\n"
            "       wani run-pe <x64-application.exe> [options] [-- arguments...]\n"
            "       wani compile <module.wasm> [--cache POLICY] [--cache-dir PATH] [--metrics PATH]\n"
            "       wani machine template|probe [--output PATH]\n"
            "       wani machine validate|effective PATH | machine diff LEFT RIGHT\n"
            "Options: --gas N --memory-mib N --handles N --write-mib N --workers N --host-memory-mib N --timeout-ms N --env NAME=VALUE\n"
            "         --no-stdin --no-stdout --no-stderr\n"
            "         --cache auto|off|require --cache-dir PATH --metrics PATH --process-report PATH --ntapi-trace PATH\n"
            "         --translator PATH --translation-model PATH --translation-cache PATH --registry-hive PATH --machine PATH\n";
        return 2;
    }
    try {
#ifdef WANI_NATIVE_RUNTIME
        if (native || native_pe) verify_native_package();
#endif
        wani::Limits limits;
        if (native || native_pe) limits.memory_bytes = (native_pe ? 128 : 64) * 1024 * 1024;
        wani::Arguments arguments;
        std::vector<const wchar_t*> environment;
        append(arguments, argv[2]);
        for (int index = 3; index < argc;) {
            const std::wstring_view name = argv[index++];
            if ((native || native_pe) && (name == L"--cache" || name == L"--cache-dir" || name == L"--gas" ||
                name == L"--translator" || name == L"--translation-model" || name == L"--translation-cache" ||
                name == L"--metrics"))
                throw std::invalid_argument("This option requires a Wasm module");
            if (name == L"--cache" || name == L"--cache-dir" || name == L"--metrics") {
                check(index < argc, "Missing option value");
                const std::wstring_view value = argv[index++];
                if (name == L"--cache-dir") limits.aot.directory = value;
                else if (name == L"--metrics") limits.aot.metrics = value;
                else if (value == L"auto") limits.aot.policy = wani::host::CachePolicy::automatic;
                else if (value == L"off") limits.aot.policy = wani::host::CachePolicy::off;
                else if (value == L"require") limits.aot.policy = wani::host::CachePolicy::require;
                else throw std::invalid_argument("Unknown cache policy");
                continue;
            }
            check(!compile_only, "Unknown compile option");
            if (name == L"--") {
                for (; index < argc; ++index) append(arguments, argv[index]);
                break;
            }
            if (name == L"--mount" || name == L"--mount-ro") {
                check(index + 1 < argc, "Mount requires a guest path and a host directory");
                std::vector<char> encoded;
                append_utf8(encoded, argv[index++], WANI_MAX_PATH_BYTES, "Mount path exceeds byte limit");
                limits.mounts.push_back({wani::guest_path(encoded.data()), std::filesystem::absolute(argv[index++]), name == L"--mount"});
                continue;
            }
            if (name == L"--cwd") {
                check(index < argc, "Missing current directory");
                std::vector<char> encoded;
                append_utf8(encoded, argv[index++], WANI_MAX_PATH_BYTES, "Current directory exceeds byte limit");
                limits.current_directory = wani::guest_path(encoded.data());
                check(limits.current_directory[1] == ':', "The current directory requires a DOS drive path");
                continue;
            }
            if (name == L"--no-stdin") {
                limits.streams.input = false;
                continue;
            }
            if (name == L"--no-stdout") {
                limits.streams.output = false;
                continue;
            }
            if (name == L"--no-stderr") {
                limits.streams.error = false;
                continue;
            }
            check(index < argc, "Missing option value");
            const wchar_t* value = argv[index++];
            if (name == L"--gas") limits.gas = positive_integer(value, INT64_MAX);
            else if (name == L"--memory-mib") limits.memory_bytes = static_cast<std::uint32_t>(positive_integer(value, 256)) * 1024 * 1024;
            else if (name == L"--handles") limits.handles = static_cast<std::uint32_t>(positive_integer(value, 4096));
            else if (name == L"--workers") limits.workers = static_cast<std::uint32_t>(positive_integer(value, 64));
            else if (name == L"--host-memory-mib") limits.host_memory_bytes = positive_integer(value, 65536) * 1024 * 1024;
            else if (name == L"--registry-hive") limits.registry_path = std::filesystem::absolute(value);
            else if (name == L"--machine") limits.machine_profile = wani::load_machine(value);
            else if (name == L"--process-report") limits.process_report = std::filesystem::absolute(value);
            else if (name == L"--ntapi-trace") {
                check(native_pe, "--ntapi-trace requires run-pe");
                limits.ntapi_trace = std::filesystem::absolute(value);
            }
            else if (name == L"--write-mib") limits.write_bytes = positive_integer(value, 4096) * 1024 * 1024;
            else if (name == L"--timeout-ms") limits.timeout_ms = static_cast<std::uint32_t>(positive_integer(value, 3600000));
            else if (name == L"--env") environment.push_back(value);
            else if (name == L"--translator") limits.translator = std::filesystem::absolute(value);
            else if (name == L"--translation-model") limits.translation_model = std::filesystem::absolute(value);
            else if (name == L"--translation-cache") limits.translation_cache = std::filesystem::absolute(value);
            else throw std::invalid_argument("Unknown option");
        }
        if (compile_only) {
            wani::host::RunMetrics metrics;
            wani::prepare_module(argv[2], limits.aot, metrics, limits.timeout_ms);
            wani::host::write_metrics(limits.aot.metrics, metrics);
            return 0;
        }
        auto module = std::filesystem::absolute(argv[2]);
        if (native) {
            check(std::filesystem::is_regular_file(module) && !_wcsicmp(module.extension().c_str(), L".exe"),
                "run-native requires an x64 PE executable");
        } else if (native_pe) {
            check(std::filesystem::is_regular_file(module), "run-pe requires an x64 PE executable");
        } else if (std::filesystem::is_directory(module)) module = package(module, limits);
        // Expose an executable name only through an existing guest mount.
        std::string guest_image;
        for (const auto& mount : limits.mounts) {
            const auto relative = module.lexically_normal().lexically_relative(std::filesystem::absolute(mount.source).lexically_normal());
            if (relative.empty() || relative.is_absolute() || *relative.begin() == L"..") continue;
            const auto utf = relative.generic_u8string();
            const auto base = wani::guest_path(mount.path);
            const auto candidate = wani::guest_path(base + (base.back() == '/' ? "" : "/") +
                std::string(reinterpret_cast<const char*>(utf.data()), utf.size()));
            if (wani::select_mount(limits.mounts, candidate) != static_cast<std::size_t>(&mount - limits.mounts.data())) continue;
            guest_image = candidate;
        }
        if (!guest_image.empty()) {
            if (native || native_pe) std::replace(guest_image.begin(), guest_image.end(), '/', '\\');
            const auto end = std::find(arguments.bytes.begin(), arguments.bytes.end(), '\0');
            std::vector<char> updated(guest_image.begin(), guest_image.end());
            updated.push_back('\0');
            updated.insert(updated.end(), end + 1, arguments.bytes.end());
            check(updated.size() <= WANI_MAX_ARGUMENT_BYTES, "Guest arguments exceed the byte limit");
            arguments.bytes = std::move(updated);
        }
        return wani::run(module, limits, arguments, encode_environment(environment), native, native_pe);
    }
    catch (const std::exception& error) {
        std::cerr << "wani: " << error.what() << '\n';
        return 1;
    }
}
