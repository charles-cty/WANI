// SPDX-License-Identifier: Apache-2.0
#include "broker/session.hpp"
#include "common/guest_abi.h"
#include <windows.h>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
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
void append(wani::Arguments& arguments, const wchar_t* value)
{
    check(arguments.count < WANI_MAX_ARGUMENTS, "Too many guest arguments");
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, -1, nullptr, 0, nullptr, nullptr);
    check(size > 0, "Guest argument contains invalid UTF-16");
    check(static_cast<std::size_t>(size) <= WANI_MAX_ARGUMENT_BYTES - arguments.bytes.size(), "Guest arguments exceed byte limit");
    const auto offset = arguments.bytes.size();
    arguments.bytes.resize(offset + size);
    check(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, -1, arguments.bytes.data() + offset, size, nullptr, nullptr) == size,
        "Cannot encode guest argument");
    ++arguments.count;
}
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 2 && std::wstring_view(argv[1]) == L"--version") {
        std::cout << "WANI 0.3.0 (" WANI_ABI_MODULE ")\n";
        return 0;
    }
    if (argc < 5 || std::wstring_view(argv[1]) != L"run") {
        std::cerr << "Usage: wani run <module.wasm> <input-directory> <output-directory> [options] [-- arguments...]\n"
            "Options: --gas N --memory-mib N --handles N --write-mib N --timeout-ms N --stdin\n";
        return 2;
    }
    try {
        wani::Limits limits;
        wani::Arguments arguments;
        append(arguments, argv[2]);
        for (int index = 5; index < argc;) {
            const std::wstring_view name = argv[index++];
            if (name == L"--") {
                for (; index < argc; ++index) append(arguments, argv[index]);
                break;
            }
            if (name == L"--stdin") {
                limits.stdin_enabled = true;
                continue;
            }
            check(index < argc, "Missing option value");
            const std::wstring_view value = argv[index++];
            if (name == L"--gas") limits.gas = positive_integer(value, INT64_MAX);
            else if (name == L"--memory-mib") limits.memory_bytes = static_cast<std::uint32_t>(positive_integer(value, 256)) * 1024 * 1024;
            else if (name == L"--handles") limits.handles = static_cast<std::uint32_t>(positive_integer(value, 4096));
            else if (name == L"--write-mib") limits.write_bytes = positive_integer(value, 4096) * 1024 * 1024;
            else if (name == L"--timeout-ms") limits.timeout_ms = static_cast<std::uint32_t>(positive_integer(value, 3600000));
            else throw std::invalid_argument("Unknown option");
        }
        return wani::run(argv[2], argv[3], argv[4], limits, arguments);
    }
    catch (const std::exception& error) {
        std::cerr << "wani: " << error.what() << '\n';
        return 1;
    }
}
