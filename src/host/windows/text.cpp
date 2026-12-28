// SPDX-License-Identifier: Apache-2.0
#include "host/text.hpp"
#include "common/guest_abi.h"
#include <windows.h>
#include <cstring>
#include <cwchar>
#include <vector>
#include <algorithm>

namespace wani::host {
std::uint32_t profile_text(std::uint32_t encoding, std::uint32_t code_page,
    const void* source, std::uint32_t bytes, void* output, std::uint32_t capacity, std::uint32_t& written)
{
    const bool decode = encoding == WANI_ANSI_TO_UTF16 || encoding == WANI_OEM_TO_UTF16;
    if (encoding < WANI_ANSI_TO_UTF16 || encoding > WANI_UTF16_TO_OEM ||
        bytes > UINT16_MAX || capacity > UINT16_MAX || ((decode ? capacity : bytes) & 1)) return WANI_STATUS_INVALID_PARAMETER;
    written = 0;
    if (!bytes) return 0;
    const auto* narrow = static_cast<const char*>(source);
    const auto* wide = static_cast<const wchar_t*>(source);
    if (decode) {
        const int units = MultiByteToWideChar(code_page, 0, narrow, bytes, nullptr, 0);
        if (!units) return WANI_STATUS_INVALID_PARAMETER;
        written = static_cast<std::uint32_t>(units) * 2;
        if (!capacity) return 0;
        std::vector<wchar_t> converted(units);
        if (MultiByteToWideChar(code_page, 0, narrow, bytes, converted.data(), units) != units) return WANI_STATUS_INVALID_PARAMETER;
        written = (std::min)(written, capacity);
        if (written >= 2 && written < static_cast<std::uint32_t>(units) * 2 &&
            converted[written / 2 - 1] >= 0xd800 && converted[written / 2 - 1] <= 0xdbff) written -= 2;
        if (written) std::memcpy(output, converted.data(), written);
        return 0;
    }
    const int count = WideCharToMultiByte(code_page, 0, wide, bytes / 2, nullptr, 0, nullptr, nullptr);
    if (!count) return WANI_STATUS_INVALID_PARAMETER;
    written = static_cast<std::uint32_t>(count);
    if (!capacity) return 0;
    std::vector<char> converted(count);
    if (WideCharToMultiByte(code_page, 0, wide, bytes / 2, converted.data(), count, nullptr, nullptr) != count)
        return WANI_STATUS_INVALID_PARAMETER;
    written = (std::min)(written, capacity);
    if (written < static_cast<std::uint32_t>(count)) {
        if (code_page == CP_UTF8) {
            while (written && (static_cast<unsigned char>(converted[written]) & 0xc0) == 0x80) --written;
        } else {
            std::uint32_t cursor = 0;
            while (cursor < written) {
                const auto next = cursor + (IsDBCSLeadByteEx(code_page, static_cast<BYTE>(converted[cursor])) ? 2u : 1u);
                if (next > written) { written = cursor; break; }
                cursor = next;
            }
        }
    }
    if (written) std::memcpy(output, converted.data(), written);
    return 0;
}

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
    void* output, std::uint32_t capacity, const wani_machine* machine)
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
    if (machine) {
        if (request.operation == WANI_TEXT_LOCALE_INFO || request.operation == WANI_TEXT_LOCALE_NAME ||
            request.operation == WANI_TEXT_MAP || request.operation == WANI_TEXT_COMPARE ||
            request.operation == WANI_TEXT_COMPARE_ANSI || request.operation == WANI_TEXT_CLASSIFY_ANSI) {
            if (request.id == LOCALE_USER_DEFAULT || request.id == LOCALE_NEUTRAL) request.id = machine->user_lcid;
            else if (request.id == LOCALE_SYSTEM_DEFAULT) request.id = machine->system_lcid;
        }
        if (request.operation == WANI_TEXT_LOCALE_INFO) request.flags |= LOCALE_NOUSEROVERRIDE;
        if (request.operation == WANI_TEXT_CP_INFO || request.operation == WANI_TEXT_DECODE || request.operation == WANI_TEXT_ENCODE) {
            if (request.id == CP_ACP || request.id == CP_THREAD_ACP) request.id = machine->ansi_code_page;
            else if (request.id == CP_OEMCP) request.id = machine->oem_code_page;
        }
    }
    const auto* locale_name = request.locale_units ? locale : nullptr;
    if (machine && request.operation == WANI_TEXT_LOCALE_ID) {
        if (!locale_name) locale_name = reinterpret_cast<const wchar_t*>(machine->user_locale);
        else if (!wcscmp(locale_name, LOCALE_NAME_SYSTEM_DEFAULT)) locale_name = reinterpret_cast<const wchar_t*>(machine->system_locale);
    }
    if (machine && request.operation == WANI_TEXT_SYSTEM_MESSAGE && !request.argument) request.argument = machine->ui_language;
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
        if (machine) {
            const auto* name = reinterpret_cast<const wchar_t*>(request.id ? machine->system_locale : machine->user_locale);
            result.value = static_cast<std::uint32_t>(wcslen(name) + 1);
            if (wide_capacity && wide_capacity < static_cast<int>(result.value)) { result.value = 0; SetLastError(ERROR_INSUFFICIENT_BUFFER); }
            else if (wide_capacity) std::memcpy(wide_output, name, result.value * 2);
        } else result.value = request.id ? GetSystemDefaultLocaleName(wide_output, wide_capacity) :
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
        const UINT pages[]{machine ? machine->ansi_code_page : GetACP(), machine ? machine->oem_code_page : GetOEMCP()};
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
