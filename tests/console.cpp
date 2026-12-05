// SPDX-License-Identifier: Apache-2.0
#include "host/windows/handle.hpp"
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

namespace {
void check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

DWORD child_exit(PROCESS_INFORMATION child, DWORD timeout)
{
    wani::UniqueHandle process(child.hProcess), thread(child.hThread);
    if (WaitForSingleObject(process.get(), timeout) != WAIT_OBJECT_0) {
        TerminateProcess(process.get(), 1);
        return 1;
    }
    DWORD code = 1;
    GetExitCodeProcess(process.get(), &code);
    return code;
}

int launch_with_file_input(const wchar_t* executable, const wchar_t* path, std::wstring arguments)
{
    SECURITY_ATTRIBUTES inheritable{sizeof(inheritable), nullptr, TRUE};
    wani::UniqueHandle input(CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, &inheritable, OPEN_EXISTING, 0, nullptr));
    wani::UniqueHandle output(CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &inheritable,
        OPEN_EXISTING, 0, nullptr));
    check(input && output, "Cannot open redirected standard handles");
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = input.get();
    startup.hStdOutput = output.get();
    startup.hStdError = output.get();
    std::wstring command = L"\"" + std::wstring(executable) + L"\" " + arguments;
    PROCESS_INFORMATION child{};
    check(CreateProcessW(executable, command.data(), nullptr, nullptr, TRUE, 0,
        nullptr, nullptr, &startup, &child), "Cannot start child with disk input");
    return static_cast<int>(child_exit(child, 10000));
}

int launch_with_console_handles(wchar_t** args)
{
    SECURITY_ATTRIBUTES inheritable{sizeof(inheritable), nullptr, TRUE};
    const DWORD sharing = FILE_SHARE_READ | FILE_SHARE_WRITE;
    wani::UniqueHandle input(CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, sharing,
        &inheritable, OPEN_EXISTING, 0, nullptr));
    wani::UniqueHandle output(CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE,
        sharing, &inheritable, OPEN_EXISTING, 0, nullptr));
    if (!input || !output) return 59;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = input.get();
    startup.hStdOutput = output.get();
    startup.hStdError = output.get();
    std::wstring base = L"\"" + std::wstring(args[0]) + L"\" run";
    for (int index = 1; index < 4; ++index) base += L" \"" + std::wstring(args[index]) + L"\"";
    const auto launch = [&](const wchar_t* arguments) {
        std::wstring command = base + arguments;
        PROCESS_INFORMATION child{};
        check(CreateProcessW(args[0], command.data(), nullptr, nullptr, TRUE, 0,
            nullptr, nullptr, &startup, &child), "Cannot start WANI with console handles");
        return child_exit(child, 3500);
    };
    CONSOLE_CURSOR_INFO cursor{37, FALSE};
    check(SetConsoleCursorPosition(output.get(), {11, 4}) && SetConsoleCursorInfo(output.get(), &cursor) &&
        SetConsoleTextAttribute(output.get(), FOREGROUND_GREEN | BACKGROUND_BLUE), "Cannot set console test state");
    if (const auto code = launch(L" --stdin -- terminal")) return static_cast<int>(code);
    if (const auto code = launch(L" --console-input -- console-input")) return static_cast<int>(code);
    if (launch(L" --console-input --timeout-ms 1000 -- console-timeout") != 1) return 58;

    INPUT_RECORD events[3]{};
    events[0].EventType = KEY_EVENT;
    events[0].Event.KeyEvent = {TRUE, 3, 'A', 30, {L'\u03a9'}, SHIFT_PRESSED};
    events[1].EventType = MOUSE_EVENT;
    events[1].Event.MouseEvent = {{7, 4}, FROM_LEFT_1ST_BUTTON_PRESSED, 0, DOUBLE_CLICK};
    events[2].EventType = KEY_EVENT;
    events[2].Event.KeyEvent = {FALSE, 1, 'Q', 16, {L'q'}, 0};
    DWORD written;
    check(FlushConsoleInputBuffer(input.get()) &&
        WriteConsoleInputW(input.get(), events, ARRAYSIZE(events), &written) && written == ARRAYSIZE(events),
        "Cannot queue console input events");
    if (const auto code = launch(L" --console-input -- events")) return static_cast<int>(code);
    return launch(L" --console-input --timeout-ms 1000 -- events-timeout") == 1 ? 0 : 114;
}
}

int wmain(int argc, wchar_t** argv)
try {
    if (argc == 6 && std::wstring_view(argv[1]) == L"--attached") return launch_with_console_handles(argv + 2);
    if (argc >= 4 && std::wstring_view(argv[1]) == L"--disk-input") {
        std::wstring arguments;
        for (int index = 4; index < argc; ++index) arguments += L" \"" + std::wstring(argv[index]) + L"\"";
        return launch_with_file_input(argv[2], argv[3], std::move(arguments));
    }
    check(argc == 5, "Expected runtime, module, input and output paths");
    HANDLE read, write;
    check(CreatePipe(&read, &write, nullptr, 0), "Cannot create console input pipe");
    wani::UniqueHandle input(read), input_writer(write);
    check(CreatePipe(&read, &write, nullptr, 0), "Cannot create console output pipe");
    wani::UniqueHandle output_reader(read), output(write);

    HPCON console;
    check(SUCCEEDED(CreatePseudoConsole({80, 25}, input.get(), output.get(), 0, &console)),
        "Cannot create pseudoconsole");
    std::unique_ptr<void, decltype(&ClosePseudoConsole)> console_owner(console, ClosePseudoConsole);
    input.reset();
    output.reset();

    SIZE_T attribute_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_size);
    std::vector<unsigned char> memory(attribute_size);
    const auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(memory.data());
    check(InitializeProcThreadAttributeList(attributes, 1, 0, &attribute_size), "Cannot initialize console attributes");
    const std::unique_ptr<std::remove_pointer_t<LPPROC_THREAD_ATTRIBUTE_LIST>, decltype(&DeleteProcThreadAttributeList)>
        attribute_owner(attributes, DeleteProcThreadAttributeList);
    check(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, console,
        sizeof(console), nullptr, nullptr), "Cannot attach child to pseudoconsole");
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attributes;
    std::wstring command = L"\"" + std::wstring(argv[0]) + L"\" --attached";
    for (int index = 1; index < argc; ++index) command += L" \"" + std::wstring(argv[index]) + L"\"";
    PROCESS_INFORMATION child{};
    check(CreateProcessW(argv[0], command.data(), nullptr, nullptr, FALSE, EXTENDED_STARTUPINFO_PRESENT,
        nullptr, nullptr, &startup.StartupInfo, &child), "Cannot start console launcher in pseudoconsole");

    std::string text;
    bool sent_input = false;
    std::thread reader([&] {
        char buffer[4096];
        DWORD count;
        while (ReadFile(output_reader.get(), buffer, sizeof(buffer), &count, nullptr) && count) {
            text.append(buffer, count);
            if (!sent_input && text.find("WANI-INPUT-READY") != std::string::npos) {
                const char keys[] = u8"\u03a9\u4e2d\ransi\rbyte\r";
                DWORD written;
                sent_input = WriteFile(input_writer.get(), keys, sizeof(keys) - 1, &written, nullptr) &&
                    written == sizeof(keys) - 1;
            }
        }
    });
    const DWORD code = child_exit(child, 10000);
    console_owner.reset();
    reader.join();
    const auto first_deadline = text.find("Session deadline exceeded");
    const auto event_timeout = text.find("EVENT-TIMEOUT-READY");
    if (code || !sent_input || text.find(u8"WANI-W-\u03a9-\u4e2d") == std::string::npos ||
        text.find("WANI-A") == std::string::npos || text.find("WANI-TIMEOUT-READY") == std::string::npos ||
        first_deadline == std::string::npos || event_timeout == std::string::npos ||
        text.find("Session deadline exceeded", event_timeout) == std::string::npos) {
        std::cerr << "Console stream check failed, child exit " << code << '\n' << text << '\n';
        return 1;
    }
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
