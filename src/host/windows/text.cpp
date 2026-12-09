// SPDX-License-Identifier: Apache-2.0
#include "host/text.hpp"
#include "common/guest_abi.h"
#include <windows.h>
#include <cstring>
#include <cwchar>
#include <vector>

namespace wani::host {
namespace {
struct LocaleList {
    std::vector<unsigned char> names;
    bool full = false;
};

BOOL CALLBACK collect_locale(wchar_t* name, DWORD flags, LPARAM context)
{
    auto& list = *reinterpret_cast<LocaleList*>(context);
    const auto units = std::wcslen(name) + 1;
    const auto bytes = sizeof(wani_locale_entry) + units * 2;
    if (bytes > WANI_MAX_TRANSFER_BYTES - sizeof(wani_text_result) - list.names.size()) {
        list.full = true;
        return FALSE;
    }
    const wani_locale_entry entry{flags, static_cast<std::uint32_t>(units)};
    const auto offset = list.names.size();
    list.names.resize(offset + bytes);
    std::memcpy(list.names.data() + offset, &entry, sizeof(entry));
    std::memcpy(list.names.data() + offset + sizeof(entry), name, units * 2);
    return TRUE;
}
}

wani_text_result text_service(const void* input, std::uint32_t bytes,
    void* output, std::uint32_t capacity)
{
    wani_text_result result{};
    result.error = ERROR_INVALID_PARAMETER;
    if (bytes < sizeof(wani_text_request) || capacity > WANI_MAX_TRANSFER_BYTES) return result;
    wani_text_request request;
    std::memcpy(&request, input, sizeof(request));
    const auto locale_bytes = std::uint64_t{request.locale_units} * 2;
    if (request.reserved || sizeof(request) + locale_bytes + request.source_bytes + request.other_bytes != bytes ||
        request.locale_units > LOCALE_NAME_MAX_LENGTH) return result;
    // Copy all UTF-16 inputs into aligned storage before calling Windows APIs.
    const auto* data = static_cast<const unsigned char*>(input) + sizeof(request);
    wchar_t locale[LOCALE_NAME_MAX_LENGTH]{};
    if (locale_bytes) std::memcpy(locale, data, static_cast<std::size_t>(locale_bytes));
    if (request.locale_units && locale[request.locale_units - 1]) return result;
    data += locale_bytes;
    std::vector<wchar_t> source((request.source_bytes + 1) / 2 + 1);
    std::memcpy(source.data(), data, request.source_bytes);
    data += request.source_bytes;
    std::vector<wchar_t> other((request.other_bytes + 1) / 2 + 1);
    std::memcpy(other.data(), data, request.other_bytes);
    const auto* locale_name = request.locale_units ? locale : nullptr;
    auto* wide_output = static_cast<wchar_t*>(output);
    const auto wide_capacity = static_cast<int>(capacity / 2);
    const auto source_units = static_cast<int>(request.source_bytes / 2);
    const auto other_units = static_cast<int>(request.other_bytes / 2);
    const auto utf16_operation = request.operation == WANI_TEXT_MAP || request.operation == WANI_TEXT_COMPARE ||
        request.operation == WANI_TEXT_CLASSIFY || request.operation == WANI_TEXT_ENCODE;
    if (utf16_operation && ((request.source_bytes | request.other_bytes) & 1)) return result;
    SetLastError(ERROR_SUCCESS);
    switch (request.operation) {
    case WANI_TEXT_UNICODE_TEST: {
        if (request.id || request.argument || request.locale_units || request.other_bytes || capacity) break;
        int flags = static_cast<int>(request.flags);
        result.value = IsTextUnicode(source.data(), static_cast<int>(request.source_bytes), &flags);
        result.detail = static_cast<std::uint32_t>(flags);
        result.error = ERROR_SUCCESS;
        return result;
    }
    case WANI_TEXT_SYSTEM_MESSAGE:
        if (request.flags > 2 || request.source_bytes || request.other_bytes || request.locale_units || !wide_capacity) break;
        result.value = FormatMessageW((request.flags ? FORMAT_MESSAGE_FROM_HMODULE : FORMAT_MESSAGE_FROM_SYSTEM) |
            FORMAT_MESSAGE_IGNORE_INSERTS, request.flags ? GetModuleHandleW(request.flags == 1 ? L"ntdll.dll" : L"kernelbase.dll") : nullptr,
            request.id, request.argument, wide_output, wide_capacity, nullptr);
        if (result.value) result.bytes = (result.value + 1) * 2;
        break;
    case WANI_TEXT_DEBUG_OUTPUT:
        if (request.flags || request.id || request.argument || request.other_bytes || request.locale_units ||
            !request.source_bytes || (request.source_bytes & 1) || source[source_units - 1]) break;
        OutputDebugStringW(source.data());
        result.value = 1;
        break;
    case WANI_TEXT_CP_INFO: {
        CPINFO info;
        if (capacity < sizeof(info)) { SetLastError(ERROR_INSUFFICIENT_BUFFER); break; }
        result.value = GetCPInfo(request.id, &info);
        if (result.value) { std::memcpy(output, &info, sizeof(info)); result.bytes = sizeof(info); }
        break;
    }
    case WANI_TEXT_LOCALE_INFO:
        result.value = locale_name ? GetLocaleInfoEx(locale_name, request.flags, wide_output, wide_capacity) :
            GetLocaleInfoW(request.id, request.flags, wide_output, wide_capacity);
        if (result.value && capacity) result.bytes = result.value * 2;
        break;
    case WANI_TEXT_LOCALE_ID:
        result.value = LocaleNameToLCID(locale_name, request.flags);
        break;
    case WANI_TEXT_LOCALE_NAME:
        result.value = LCIDToLocaleName(request.id, wide_output, wide_capacity, request.flags);
        if (result.value && capacity) result.bytes = result.value * 2;
        break;
    case WANI_TEXT_DEFAULT_LOCALE:
        result.value = request.id ? GetSystemDefaultLocaleName(wide_output, wide_capacity) :
            GetUserDefaultLocaleName(wide_output, wide_capacity);
        if (result.value && capacity) result.bytes = result.value * 2;
        break;
    case WANI_TEXT_MAP: {
        const auto count = request.flags & LCMAP_SORTKEY ? static_cast<int>(capacity) : wide_capacity;
        result.value = locale_name ? LCMapStringEx(locale_name, request.flags, source.data(), source_units,
            wide_output, count, nullptr, nullptr, 0) : LCMapStringW(request.id, request.flags,
            source.data(), source_units, wide_output, count);
        if (result.value && capacity) result.bytes = result.value * (request.flags & LCMAP_SORTKEY ? 1 : 2);
        break;
    }
    case WANI_TEXT_COMPARE:
        result.value = locale_name ? CompareStringEx(locale_name, request.flags, source.data(), source_units,
            other.data(), other_units, nullptr, nullptr, 0) : CompareStringW(request.id, request.flags,
            source.data(), source_units, other.data(), other_units);
        break;
    case WANI_TEXT_COMPARE_ANSI:
        if (request.locale_units || request.argument || capacity) break;
        result.value = CompareStringA(request.id, request.flags,
            reinterpret_cast<const char*>(source.data()), static_cast<int>(request.source_bytes),
            reinterpret_cast<const char*>(other.data()), static_cast<int>(request.other_bytes));
        break;
    case WANI_TEXT_CLASSIFY:
        if (capacity < request.source_bytes) { SetLastError(ERROR_INSUFFICIENT_BUFFER); break; }
        result.value = GetStringTypeW(request.flags, source.data(), source_units, static_cast<WORD*>(output));
        if (result.value) result.bytes = request.source_bytes;
        break;
    case WANI_TEXT_CLASSIFY_ANSI:
        if (capacity / 2 < request.source_bytes) { SetLastError(ERROR_INSUFFICIENT_BUFFER); break; }
        result.value = GetStringTypeExA(request.id, request.flags,
            reinterpret_cast<const char*>(source.data()), request.source_bytes, static_cast<WORD*>(output));
        if (result.value) result.bytes = request.source_bytes * 2;
        break;
    case WANI_TEXT_DECODE:
        result.value = MultiByteToWideChar(request.id, request.flags,
            reinterpret_cast<const char*>(source.data()), request.source_bytes, wide_output, wide_capacity);
        if (result.value && capacity) result.bytes = result.value * 2;
        break;
    case WANI_TEXT_ENCODE: {
        BOOL used = FALSE;
        const char fallback = static_cast<char>(request.argument);
        result.value = WideCharToMultiByte(request.id, request.flags, source.data(), source_units,
            static_cast<char*>(output), capacity, request.argument ? &fallback : nullptr,
            request.other_bytes ? &used : nullptr);
        result.detail = used;
        if (result.value && capacity) result.bytes = result.value;
        break;
    }
    case WANI_TEXT_ENUM_LOCALES: {
        LocaleList list;
        result.value = EnumSystemLocalesEx(collect_locale, request.flags, reinterpret_cast<LPARAM>(&list), nullptr);
        if (list.full || list.names.size() > capacity) {
            result.value = 0;
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
        } else if (result.value) {
            result.bytes = static_cast<std::uint32_t>(list.names.size());
            result.detail = result.bytes;
            std::memcpy(output, list.names.data(), result.bytes);
        }
        break;
    }
    case WANI_TEXT_CODE_PAGES: {
        const UINT pages[]{GetACP(), GetOEMCP()};
        if (capacity < sizeof(pages)) { SetLastError(ERROR_INSUFFICIENT_BUFFER); break; }
        std::memcpy(output, pages, sizeof(pages));
        result.value = 1;
        result.bytes = sizeof(pages);
        break;
    }
    default: SetLastError(ERROR_INVALID_PARAMETER); break;
    }
    result.error = result.value ? ERROR_SUCCESS : GetLastError();
    if (!result.value && !result.error) result.error = ERROR_INVALID_PARAMETER;
    return result;
}
}
