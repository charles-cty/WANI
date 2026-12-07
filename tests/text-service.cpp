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
    const void* source = nullptr)
{
    if (locale) request.locale_units = static_cast<std::uint32_t>(wcslen(locale) + 1);
    std::vector<unsigned char> input(sizeof(request) + request.locale_units * 2 + request.source_bytes);
    std::memcpy(input.data(), &request, sizeof(request));
    if (locale) std::memcpy(input.data() + sizeof(request), locale, request.locale_units * 2);
    if (source) std::memcpy(input.data() + sizeof(request) + request.locale_units * 2, source, request.source_bytes);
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
        std::cout << "Text service integration passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
