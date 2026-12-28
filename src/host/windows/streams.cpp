// SPDX-License-Identifier: Apache-2.0
#include "host/channel.hpp"
#include "native.hpp"
#include <windows.h>
#include <winternl.h>
#include <cstddef>
#include <cstring>
#include <atomic>
#include <array>
#include <algorithm>
#include <string>
#include <thread>
#include <vector>
#include <stdexcept>

extern "C" __declspec(dllimport) NTSTATUS NTAPI NtQueryInformationFile(HANDLE, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS);

namespace wani::host {
static_assert(sizeof(INPUT_RECORD) == WANI_TERMINAL_RECORD_BYTES);
struct InputRead::State {
    std::vector<unsigned char> buffer;
    std::uint32_t mode;
    FileResult result{};
    std::atomic<bool> complete{false};
    HANDLE started;
    std::thread thread;
    State(std::uint32_t capacity, std::uint32_t encoding)
        : buffer(capacity), mode(encoding), started(CreateEventW(nullptr, TRUE, FALSE, nullptr))
    {
        if (!started) throw std::runtime_error("Cannot create input cancellation event");
        try {
            thread = std::thread([this] {
                SetEvent(started);
                result = read_stdin(buffer.data(), static_cast<std::uint32_t>(buffer.size()), mode);
                complete.store(true, std::memory_order_release);
            });
        } catch (...) { CloseHandle(started); throw; }
    }
    ~State()
    {
        WaitForSingleObject(started, INFINITE);
        while (!complete.load(std::memory_order_acquire)) {
            CancelSynchronousIo(thread.native_handle());
            if (WaitForSingleObject(thread.native_handle(), 10) == WAIT_OBJECT_0) break;
        }
        thread.join();
        CloseHandle(started);
    }
};

InputRead::InputRead(std::uint32_t capacity, std::uint32_t mode)
    : state_(std::make_unique<State>(capacity, mode)) {}
InputRead::~InputRead() = default;
FileResult InputRead::poll(void* buffer, std::uint32_t capacity, std::uint32_t mode)
{
    if (capacity != state_->buffer.size() || mode != state_->mode) return {0x80000011u};
    if (!state_->complete.load(std::memory_order_acquire)) return {0x103u};
    const auto result = state_->result;
    if (result.value) std::memcpy(buffer, state_->buffer.data(), result.value);
    return result;
}

static HANDLE standard_handle(std::uint32_t stream)
{
    constexpr DWORD standard_handles[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
    return GetStdHandle(standard_handles[stream]);
}

static std::uint32_t terminal_error()
{
    return WANI_STATUS_WIN32 | (GetLastError() & UINT16_MAX);
}

static wani_terminal_screen screen_record(const CONSOLE_SCREEN_BUFFER_INFO& info)
{
    return {{info.dwSize.X, info.dwSize.Y}, {info.dwCursorPosition.X, info.dwCursorPosition.Y},
        {info.dwMaximumWindowSize.X, info.dwMaximumWindowSize.Y}, info.srWindow.Left, info.srWindow.Top,
        info.srWindow.Right, info.srWindow.Bottom, info.wAttributes, 0};
}

FileResult query_terminal(std::uint32_t stream, std::uint32_t kind, void* buffer)
{
    const HANDLE handle = standard_handle(stream);
    switch (kind) {
    case WANI_TERMINAL_MODE: {
        DWORD mode;
        if (!GetConsoleMode(handle, &mode)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, mode};
    }
    case WANI_TERMINAL_CODE_PAGE: {
        DWORD mode;
        if (!GetConsoleMode(handle, &mode)) return {terminal_error()};
        const UINT code_page = stream == 0 ? GetConsoleCP() : GetConsoleOutputCP();
        return code_page ? FileResult{WANI_STATUS_SUCCESS, code_page} : FileResult{terminal_error()};
    }
    case WANI_TERMINAL_SCREEN: {
        CONSOLE_SCREEN_BUFFER_INFO info;
        if (!GetConsoleScreenBufferInfo(handle, &info)) return {terminal_error()};
        const auto screen = screen_record(info);
        std::memcpy(buffer, &screen, sizeof(screen));
        return {};
    }
    default: return {WANI_STATUS_INVALID_PARAMETER};
    }
}

FileResult stream_kind(std::uint32_t stream)
{
    // Native standard handles stay fixed for the broker lifetime. Query before
    // guest I/O: a type query can queue behind a blocked synchronous pipe write.
    static const auto kinds = [] {
        std::array<FileResult, 3> result{};
        for (std::uint32_t index = 0; index < result.size(); ++index) {
            switch (GetFileType(standard_handle(index))) {
            case FILE_TYPE_DISK: result[index] = {WANI_STATUS_SUCCESS, WANI_STREAM_DISK}; break;
            case FILE_TYPE_CHAR: result[index] = {WANI_STATUS_SUCCESS, WANI_STREAM_CHARACTER}; break;
            case FILE_TYPE_PIPE: result[index] = {WANI_STATUS_SUCCESS, WANI_STREAM_PIPE}; break;
            default: result[index] = {WANI_STATUS_INVALID_HANDLE}; break;
            }
        }
        return result;
    }();
    return kinds[stream];
}

bool console_attached() { return GetConsoleCP() != 0; }

FileResult console_title(std::uint32_t mode, void* buffer, std::uint32_t bytes, std::uint32_t& transferred)
{
    transferred = 0;
    const bool ansi = (mode & WANI_CONSOLE_TITLE_ANSI) != 0;
    const auto operation = mode & ~WANI_CONSOLE_TITLE_ANSI;
    if (bytes > WANI_CONSOLE_TITLE_MAX_BYTES || (!ansi && (bytes & 1)) ||
        operation < WANI_CONSOLE_TITLE_CURRENT || operation > WANI_CONSOLE_TITLE_SET)
        return {WANI_STATUS_INVALID_PARAMETER};
    if (operation == WANI_CONSOLE_TITLE_SET) {
        if (ansi) {
            std::string title(bytes, '\0');
            if (bytes) std::memcpy(title.data(), buffer, bytes);
            if (title.find('\0') != title.npos) return {WANI_STATUS_INVALID_PARAMETER};
            return SetConsoleTitleA(title.c_str()) ? FileResult{} : FileResult{terminal_error()};
        }
        std::wstring title(bytes / 2, L'\0');
        if (bytes) std::memcpy(title.data(), buffer, bytes);
        if (title.find(L'\0') != title.npos) return {WANI_STATUS_INVALID_PARAMETER};
        return SetConsoleTitleW(title.c_str()) ? FileResult{} : FileResult{terminal_error()};
    }
    SetLastError(ERROR_SUCCESS);
    const bool original = operation == WANI_CONSOLE_TITLE_ORIGINAL;
    if (ansi && bytes) static_cast<unsigned char*>(buffer)[0] = 0xff;
    const DWORD length = ansi ? (original ? GetConsoleOriginalTitleA(static_cast<char*>(buffer), bytes) :
        GetConsoleTitleA(static_cast<char*>(buffer), bytes)) :
        (original ? GetConsoleOriginalTitleW(static_cast<WCHAR*>(buffer), bytes / 2) :
        GetConsoleTitleW(static_cast<WCHAR*>(buffer), bytes / 2));
    if (!length && GetLastError()) return {terminal_error()};
    if (bytes) {
        if (ansi) {
            if (length) transferred = (std::min)(static_cast<std::uint32_t>(length) + 1, bytes);
            else if (!*static_cast<const char*>(buffer)) transferred = 1;
        } else if (original && length < bytes / 2) transferred = length * 2;
        else transferred = ((std::min)(static_cast<std::uint32_t>(length), bytes / 2 - 1) + 1) * 2;
    }
    return {0, length};
}

FileResult set_terminal_attributes(std::uint32_t stream, std::uint16_t attributes)
{
    return SetConsoleTextAttribute(standard_handle(stream), attributes) ? FileResult{} : FileResult{terminal_error()};
}

FileResult set_terminal_mode(std::uint32_t stream, std::uint32_t mode)
{
    return SetConsoleMode(standard_handle(stream), mode) ? FileResult{} : FileResult{terminal_error()};
}

FileResult stdin_file_standard(void* buffer)
{
    const auto kind = stream_kind(0);
    if (kind.status || kind.value != WANI_STREAM_DISK) return {WANI_STATUS_INVALID_HANDLE};

    struct Standard { LARGE_INTEGER allocation, size; ULONG links; BOOLEAN deleted, directory; } native{};
    IO_STATUS_BLOCK io{};
    const auto status = NtQueryInformationFile(standard_handle(0), &io, &native, sizeof(native),
        static_cast<FILE_INFORMATION_CLASS>(5)); // FileStandardInformation
    if (status < 0) return {static_cast<std::uint32_t>(status)};
    const wani_file_standard result{static_cast<std::uint64_t>(native.allocation.QuadPart),
        static_cast<std::uint64_t>(native.size.QuadPart), native.links, native.deleted, native.directory, {}};
    std::memcpy(buffer, &result, sizeof(result));
    return {};
}

FileResult stdin_file_position(void* buffer)
{
    if (stream_kind(0).value != WANI_STREAM_DISK) return {WANI_STATUS_INVALID_HANDLE};
    LARGE_INTEGER zero{}, position{};
    if (!SetFilePointerEx(standard_handle(0), zero, &position, FILE_CURRENT)) return {terminal_error()};
    std::memcpy(buffer, &position.QuadPart, sizeof(position.QuadPart));
    return {};
}

FileResult read_stdin_at(std::uint64_t offset, void* buffer, std::uint32_t length)
{
    if (stream_kind(0).value != WANI_STREAM_DISK) return {WANI_STATUS_INVALID_HANDLE};
    if (!length) return {};
    const HANDLE input = standard_handle(0);
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(input, position, nullptr, FILE_BEGIN)) return {terminal_error()};
    DWORD count;
    if (!ReadFile(input, buffer, length, &count, nullptr)) {
        if (GetLastError() == ERROR_HANDLE_EOF) return {WANI_STATUS_END_OF_FILE};
        return {terminal_error()};
    }
    return count ? FileResult{WANI_STATUS_SUCCESS, count} : FileResult{WANI_STATUS_END_OF_FILE};
}

FileResult stdin_read_only_section(std::uint64_t requested, std::uint32_t available, Object& section)
{
    wani_file_standard info{};
    if (const auto queried = stdin_file_standard(&info); queried.status) return queried;
    const auto bytes = requested ? requested : info.size;
    if (!bytes || bytes > info.size) return {WANI_STATUS_INVALID_PARAMETER};
    constexpr auto mask = WANI_VM_PAGE_BYTES - 1;
    if (bytes > (available & ~mask)) return {WANI_STATUS_QUOTA_EXCEEDED};
    const auto status = read_only_file_section(standard_handle(0), bytes, section);
    return {status, status ? 0 : static_cast<std::uint32_t>(bytes)};
}

FileResult read_stdin(void* buffer, std::uint32_t capacity, std::uint32_t mode)
{
    const auto kind = stream_kind(0);
    if (kind.status) return kind;
    const HANDLE handle = standard_handle(0);
    DWORD count = 0;
    if (mode == WANI_TERMINAL_RECORDS_ANSI || mode == WANI_TERMINAL_RECORDS_UTF16) {
        auto records = static_cast<INPUT_RECORD*>(buffer);
        const auto length = capacity / static_cast<DWORD>(sizeof(INPUT_RECORD));
        const auto success = mode == WANI_TERMINAL_RECORDS_ANSI ?
            ReadConsoleInputA(handle, records, length, &count) : ReadConsoleInputW(handle, records, length, &count);
        return success ? FileResult{WANI_STATUS_SUCCESS, count * static_cast<DWORD>(sizeof(INPUT_RECORD))} :
            FileResult{terminal_error()};
    }
    if (mode && kind.value != WANI_STREAM_CHARACTER) return {WANI_STATUS_WIN32 | ERROR_INVALID_FUNCTION};
    if (!capacity) return {};
    if (mode == WANI_TERMINAL_UTF16) {
        if (!ReadConsoleW(handle, buffer, capacity / sizeof(wchar_t), &count, nullptr)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, count * static_cast<DWORD>(sizeof(wchar_t))};
    }
    if (mode == WANI_TERMINAL_ANSI) {
        if (!ReadConsoleA(handle, buffer, capacity, &count, nullptr)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, count};
    }
    if (ReadFile(handle, buffer, capacity, &count, nullptr))
        return count ? FileResult{WANI_STATUS_SUCCESS, count} : FileResult{WANI_STATUS_END_OF_FILE};

    switch (GetLastError()) {
    case ERROR_MORE_DATA: return {WANI_STATUS_SUCCESS, count};
    case ERROR_HANDLE_EOF:
    case ERROR_BROKEN_PIPE: return {WANI_STATUS_END_OF_FILE};
    case ERROR_ACCESS_DENIED: return {WANI_STATUS_ACCESS_DENIED};
    case ERROR_INVALID_HANDLE: return {WANI_STATUS_INVALID_HANDLE};
    default: return {0xc0000001}; // STATUS_UNSUCCESSFUL
    }
}

FileResult write_stream(std::uint32_t stream, const void* buffer, std::uint32_t length, std::uint32_t encoding)
{
    const HANDLE handle = standard_handle(stream);
    DWORD written = 0;
    if (encoding == WANI_TERMINAL_UTF16) {
        if (!WriteConsoleW(handle, buffer, length / sizeof(wchar_t), &written, nullptr)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, written * static_cast<DWORD>(sizeof(wchar_t))};
    }
    if (encoding == WANI_TERMINAL_ANSI) {
        if (!WriteConsoleA(handle, buffer, length, &written, nullptr)) return {terminal_error()};
        return {WANI_STATUS_SUCCESS, written};
    }
    if (!WriteFile(handle, buffer, length, &written, nullptr)) {
        const DWORD error = GetLastError();
        return {error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA ? 0xc000014b :
            error == ERROR_INVALID_HANDLE ? WANI_STATUS_INVALID_HANDLE : 0xc0000001};
    }
    return {WANI_STATUS_SUCCESS, written};
}
}
