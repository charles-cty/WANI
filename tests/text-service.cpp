// SPDX-License-Identifier: Apache-2.0
#include "host/text.hpp"
#include <windows.h>
#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {
void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

std::vector<unsigned char> request_bytes(wani_text_request request, const wchar_t* locale,
    const void* source = nullptr, const void* other = nullptr)
{
    if (locale) request.locale_units = static_cast<std::uint32_t>(wcslen(locale) + 1);
    std::vector<unsigned char> input(sizeof(request) + request.locale_units * 2 + request.source_bytes + request.other_bytes);
    std::memcpy(input.data(), &request, sizeof(request));
    if (locale) std::memcpy(input.data() + sizeof(request), locale, request.locale_units * 2);
    if (source) std::memcpy(input.data() + sizeof(request) + request.locale_units * 2, source, request.source_bytes);
    if (other) std::memcpy(input.data() + sizeof(request) + request.locale_units * 2 + request.source_bytes,
        other, request.other_bytes);
    return input;
}

wani_text_result call(const std::vector<unsigned char>& input, void* output, std::uint32_t capacity)
{
    return wani::host::text_service(input.data(), static_cast<std::uint32_t>(input.size()), output, capacity);
}
}

int main()
{
    try {
        for (const auto* locale : {L"en-US", L"de-DE", L"ja-JP"}) {
            for (const auto type : {LOCALE_SDECIMAL, LOCALE_SENGLANGUAGE, LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER}) {
                const auto input = request_bytes({WANI_TEXT_LOCALE_INFO, static_cast<std::uint32_t>(type)}, locale);
                const auto query = call(input, nullptr, 0);
                const int expected_units = GetLocaleInfoEx(locale, type, nullptr, 0);
                require(!query.error && query.value == static_cast<unsigned>(expected_units) && !query.bytes,
                    "Locale size query differs from Windows");
                std::array<wchar_t, 128> actual{}, expected{};
                const auto exact_bytes = static_cast<std::uint32_t>(expected_units * 2);
                const auto result = call(input, actual.data(), exact_bytes);
                require(GetLocaleInfoEx(locale, type, expected.data(), expected_units) == expected_units,
                    "Native locale lookup failed");
                require(!result.error && result.bytes == exact_bytes && !memcmp(actual.data(), expected.data(), exact_bytes),
                    "Exact-capacity locale result differs");
                const auto short_result = call(input, actual.data(), exact_bytes - 2);
                // Zero capacity is the size-query form.
                if (exact_bytes > 2) require(short_result.error == ERROR_INSUFFICIENT_BUFFER && !short_result.bytes,
                    "Short locale output did not fail");
            }
        }
        const wchar_t letters[] = L"a\u03c9Z";
        const auto mapping = request_bytes({WANI_TEXT_MAP, LCMAP_UPPERCASE, LOCALE_INVARIANT, 0, 0, sizeof(letters)}, nullptr, letters);
        std::array<wchar_t, 8> mapped{};
        const auto mapped_result = call(mapping, mapped.data(), sizeof(mapped));
        require(!mapped_result.error && !wcscmp(mapped.data(), L"A\u03a9Z"), "Unicode case mapping differs");
        std::uint32_t random = 0x39a70d15;
        const unsigned char alphabet[]{0, 'A', 'a', 'B', 'z', '-', '_', 0x82, 0xa0, 0xc4, 0xe4};
        for (const LCID locale : {0x0409u, 0x0411u}) {
            for (unsigned sample = 0; sample < 192; ++sample) {
                std::array<char, 9> left{}, right{};
                for (auto* text : {&left, &right}) {
                    for (char& byte : *text) {
                        random = random * 1664525u + 1013904223u;
                        byte = static_cast<char>(alphabet[(random >> 16) % std::size(alphabet)]);
                    }
                }
                const unsigned left_bytes = sample % 10, right_bytes = (sample / 10) % 10;
                const DWORD flags = sample % 3 == 0 ? NORM_IGNORECASE : sample % 3 == 1 ? SORT_STRINGSORT : 0;
                SetLastError(ERROR_SUCCESS);
                const int expected = CompareStringA(locale, flags, left.data(), left_bytes, right.data(), right_bytes);
                const DWORD expected_error = expected ? ERROR_SUCCESS : GetLastError();
                const auto input = request_bytes({WANI_TEXT_COMPARE_ANSI, flags, locale, 0, 0, left_bytes, right_bytes},
                    nullptr, left.data(), right.data());
                const auto actual = call(input, nullptr, 0);
                require(actual.value == static_cast<unsigned>(expected) && actual.error == expected_error && !actual.bytes,
                    "Counted ANSI comparison differs from Windows");
            }
        }
        const auto ansi = request_bytes({WANI_TEXT_COMPARE_ANSI, 0, 0x0409, 0, 0, 1, 2}, nullptr, "b", "aa");
        require(call(ansi, nullptr, 0).value == CSTR_GREATER_THAN, "Asymmetric ANSI spans differ");
        require(call(ansi, mapped.data(), sizeof(mapped)).error == ERROR_INVALID_PARAMETER,
            "ANSI comparison accepted output storage");
        const char invalid_utf8[]{static_cast<char>(0xc0), static_cast<char>(0x80)};
        const auto decoding = request_bytes({WANI_TEXT_DECODE, MB_ERR_INVALID_CHARS, CP_UTF8, 0, 0, sizeof(invalid_utf8)}, nullptr, invalid_utf8);
        require(call(decoding, mapped.data(), sizeof(mapped)).error == ERROR_NO_UNICODE_TRANSLATION,
            "Invalid UTF-8 was accepted");
        auto malformed = mapping;
        malformed.pop_back();
        require(call(malformed, mapped.data(), sizeof(mapped)).error == ERROR_INVALID_PARAMETER,
            "Truncated request was accepted");
        wani_text_request odd{WANI_TEXT_MAP, LCMAP_UPPERCASE, LOCALE_INVARIANT, 0, 0, 1};
        require(call(request_bytes(odd, nullptr, letters), mapped.data(), sizeof(mapped)).error == ERROR_INVALID_PARAMETER,
            "Odd UTF-16 input was accepted");
        auto locale_input = request_bytes({WANI_TEXT_LOCALE_INFO, LOCALE_SDECIMAL}, L"de-DE");
        locale_input.back() = 1;
        require(call(locale_input, mapped.data(), sizeof(mapped)).error == ERROR_INVALID_PARAMETER,
            "Unterminated locale name was accepted");
        std::array<wchar_t, 512> message{}, expected_message{};
        const DWORD expected_length = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr, ERROR_FILE_NOT_FOUND, 0, expected_message.data(), static_cast<DWORD>(expected_message.size()), nullptr);
        require(expected_length != 0, "Native system message lookup failed");
        const auto system_request = request_bytes({WANI_TEXT_SYSTEM_MESSAGE, 0, ERROR_FILE_NOT_FOUND}, nullptr);
        const auto system_result = call(system_request, message.data(), static_cast<std::uint32_t>(message.size() * 2));
        require(!system_result.error && system_result.value == expected_length &&
            system_result.bytes == (expected_length + 1) * 2 && !wcscmp(message.data(), expected_message.data()),
            "System message lookup differs from Windows");
        require(call(system_request, message.data(), expected_length * 2).error == ERROR_INSUFFICIENT_BUFFER,
            "System message lookup accepted a missing terminator slot");
        require(call(request_bytes({WANI_TEXT_SYSTEM_MESSAGE, 3, ERROR_FILE_NOT_FOUND}, nullptr),
            message.data(), sizeof(message)).error == ERROR_INVALID_PARAMETER, "Invalid system module was accepted");
        const wchar_t unterminated_debug[] = {'x'};
        require(call(request_bytes({WANI_TEXT_DEBUG_OUTPUT, 0, 0, 0, 0, sizeof(unterminated_debug)},
            nullptr, unterminated_debug), nullptr, 0).error == ERROR_INVALID_PARAMETER,
            "Unterminated diagnostic input was accepted");
        std::cout << "Text service integration passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
