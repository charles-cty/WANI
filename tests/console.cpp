// SPDX-License-Identifier: Apache-2.0
#include "host/windows/handle.hpp"
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>

namespace {
std::wstring quote(std::wstring_view text)
{
    std::wstring result = L"\"";
    std::size_t slashes = 0;
    for (const auto character : text) {
        if (character == L'\\') { ++slashes; continue; }
        result.append(character == L'"' ? slashes * 2 + 1 : slashes, L'\\');
        result += character;
        slashes = 0;
    }
    result.append(slashes * 2, L'\\');
    result += L'"';
    return result;
}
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
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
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
    base += L" \"" + std::wstring(args[1]) + L"\" --mount-ro C:\\ \"" +
        std::filesystem::path(args[2]).parent_path().wstring() + L"\" --mount C:\\output \"" +
        std::wstring(args[3]) + L"\" --cwd C:\\";
    const auto launch = [&](const wchar_t* arguments) {
        std::wstring command = base + arguments;
        PROCESS_INFORMATION child{};
        check(CreateProcessW(args[0], command.data(), nullptr, nullptr, TRUE, 0,
            nullptr, nullptr, &startup, &child), "Cannot start WANI with console handles");
        return child_exit(child, 3500);
    };
    check(SetConsoleCursorPosition(output.get(), {11, 4}) &&
        SetConsoleTextAttribute(output.get(), FOREGROUND_GREEN | BACKGROUND_BLUE), "Cannot set console test state");
    if (const auto code = launch(L" --no-stdin -- terminal")) return static_cast<int>(code);
    if (const auto code = launch(L" -- console-input")) return static_cast<int>(code);
    INPUT_RECORD records[3]{};
    records[0].EventType = KEY_EVENT;
    records[0].Event.KeyEvent = {TRUE, 3, 'A', 0x1e, {L'A'}, LEFT_CTRL_PRESSED | SHIFT_PRESSED};
    records[1].EventType = WINDOW_BUFFER_SIZE_EVENT;
    records[1].Event.WindowBufferSizeEvent.dwSize = {37, 19};
    records[2].EventType = KEY_EVENT;
    records[2].Event.KeyEvent = {FALSE, 2, 'Z', 0x2c, {0x03a9}, 0};
    DWORD written;
    check(FlushConsoleInputBuffer(input.get()) && WriteConsoleInputW(input.get(), records, 3, &written) && written == 3,
        "Cannot queue console input records");
    if (const auto code = launch(L" -- key-records")) return static_cast<int>(code);
    records[0].Event.KeyEvent = {FALSE, 1, 'A', 0x1e, {L'A'}, 0};
    records[1].EventType = KEY_EVENT;
    records[1].Event.KeyEvent = {TRUE, 1, 'K', 0x25, {L'K'}, 0};
    records[2].Event.KeyEvent = {TRUE, 1, 'Z', 0x2c, {0x03a9}, 0};
    check(FlushConsoleInputBuffer(input.get()) && WriteConsoleInputW(input.get(), records, 3, &written) && written == 3,
        "Cannot queue CRT input records");
    if (const auto code = launch(L" -- getch")) return static_cast<int>(code);
    DWORD input_mode;
    check(GetConsoleMode(input.get(), &input_mode), "Cannot save console mode for cancellation test");
    const auto cancelled = launch(L" --timeout-ms 1000 -- key-timeout");
    check(SetConsoleMode(input.get(), input_mode), "Cannot restore console mode after cancellation test");
    if (cancelled != 1) return 165;
    return launch(L" --timeout-ms 1000 -- console-timeout") == 1 ? 0 : 58;
}

int launch_command_shell(wchar_t** args)
{
    SECURITY_ATTRIBUTES inheritable{sizeof(inheritable), nullptr, TRUE};
    const DWORD sharing = FILE_SHARE_READ | FILE_SHARE_WRITE;
    wani::UniqueHandle input(CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, sharing,
        &inheritable, OPEN_EXISTING, 0, nullptr));
    wani::UniqueHandle output(CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, sharing,
        &inheritable, OPEN_EXISTING, 0, nullptr));
    check(input && output, "Cannot open command processor console");
    std::wstring command = quote(args[0]) + L" run-pe " + quote(args[1]) +
        L" --mount-ro C:\\ " + quote(std::filesystem::path(args[0]).parent_path().wstring());
    wchar_t windows[MAX_PATH];
    check(GetWindowsDirectoryW(windows, MAX_PATH) != 0, "Cannot locate Windows resources");
    command += L" --mount-ro C:\\Windows " + quote(windows) + L" --timeout-ms 5000 -- /d /q";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = input.get();
    startup.hStdOutput = output.get();
    startup.hStdError = output.get();
    PROCESS_INFORMATION child{};
    check(CreateProcessW(args[0], command.data(), nullptr, nullptr, TRUE, 0,
        nullptr, nullptr, &startup, &child), "Cannot start command processor");
    return static_cast<int>(child_exit(child, 7000));
}

bool convert_control_break;
BOOL WINAPI preserve_launcher(DWORD event)
{
    if (convert_control_break && event == CTRL_C_EVENT) GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0);
    return TRUE;
}

int launch_control_case(wchar_t** args, bool translated, const wchar_t* backend = L"run")
{
    convert_control_break = std::wstring_view(args[2]) == L"break" || std::wstring_view(args[2]) == L"break-signal";
    check(SetConsoleCtrlHandler(preserve_launcher, TRUE), "Cannot register launcher control handler");
    SECURITY_ATTRIBUTES inheritable{sizeof(inheritable), nullptr, TRUE};
    const DWORD sharing = FILE_SHARE_READ | FILE_SHARE_WRITE;
    wani::UniqueHandle input(CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, sharing,
        &inheritable, OPEN_EXISTING, 0, nullptr));
    wani::UniqueHandle output(CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, sharing,
        &inheritable, OPEN_EXISTING, 0, nullptr));
    check(input && output, "Cannot open control test console");
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = input.get();
    startup.hStdOutput = output.get();
    startup.hStdError = output.get();
    std::wstring command = quote(args[0]);
    if (std::wstring_view(args[1]) != L"-") {
        const auto gas = std::wstring_view(args[2]) == L"fuel" ? L"1000000000" : L"9223372036854775807";
        command += L" " + std::wstring(backend) + L" " + quote(args[1]) + L" --memory-mib 256 --timeout-ms " +
            (translated ? L"60000" : L"10000");
        if (std::wstring_view(backend) == L"run") command += L" --gas " + std::wstring(gas);
        if (translated) command += L" --translator " + quote(args[3]) + L" --translation-model " + quote(args[4]) +
            L" --translation-cache " + quote(args[5]);
        command += L" --";
    }
    command += L" " + quote(args[2]);
    PROCESS_INFORMATION child{};
    check(CreateProcessW(args[0], command.data(), nullptr, nullptr, TRUE, 0,
        nullptr, nullptr, &startup, &child), "Cannot start control test application");
    return static_cast<int>(child_exit(child, translated ? 72000 : 12000));
}
}

int wmain(int argc, wchar_t** argv)
try {
    if (argc == 4 && std::wstring_view(argv[1]) == L"--titles-without-console") {
        FreeConsole();
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION child{};
        std::wstring command = quote(argv[2]) + L" run-pe " + quote(argv[3]) + L" -- detached";
        check(CreateProcessW(argv[2], command.data(), nullptr, nullptr, FALSE, DETACHED_PROCESS,
            nullptr, nullptr, &startup, &child) != 0, "Cannot start broker without a console");
        return static_cast<int>(child_exit(child, 15000));
    }
    if (argc == 4 && std::wstring_view(argv[1]) == L"--titles-attached") {
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION child{};
        std::wstring command = L"pwsh.exe -File " + quote(argv[2]) + L" -BuildDirectory " + quote(argv[3]);
        check(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, 0,
            nullptr, nullptr, &startup, &child) != 0, "Cannot start console title tests");
        return static_cast<int>(child_exit(child, 60000));
    }
    if (argc == 4 && std::wstring_view(argv[1]) == L"--shell-attached") return launch_command_shell(argv + 2);
    if (argc == 6 && std::wstring_view(argv[1]) == L"--attached") return launch_with_console_handles(argv + 2);
    if (argc == 5 && std::wstring_view(argv[1]) == L"--native-events-attached")
        return launch_control_case(argv + 2, false, L"run-native");
    if (argc == 5 && std::wstring_view(argv[1]) == L"--native-pe-events-attached")
        return launch_control_case(argv + 2, false, L"run-pe");
    if ((argc == 5 || argc == 8) && std::wstring_view(argv[1]) == L"--events-attached")
        return launch_control_case(argv + 2, argc == 8);
    if (argc >= 4 && std::wstring_view(argv[1]) == L"--disk-input") {
        std::wstring arguments;
        for (int index = 4; index < argc; ++index) arguments += L" " + quote(argv[index]);
        return launch_with_file_input(argv[2], argv[3], std::move(arguments));
    }
    const bool translated = argc == 8 && std::wstring_view(argv[1]) == L"--translated-events";
    const bool shell_case = argc == 4 && std::wstring_view(argv[1]) == L"--shell";
    const bool title_case = argc == 4 && std::wstring_view(argv[1]) == L"--titles";
    check(argc == 5 || translated || shell_case || title_case, "Expected runtime, module, input and output paths");
    const bool native_control = std::wstring_view(argv[1]) == L"--native-events";
    const bool native_pe_control = std::wstring_view(argv[1]) == L"--native-pe-events";
    const bool control_case = translated || native_control || native_pe_control || std::wstring_view(argv[1]) == L"--events";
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
    std::wstring command = quote(argv[0]) + (title_case ? L" --titles-attached" : shell_case ? L" --shell-attached" : native_control ? L" --native-events-attached" :
        native_pe_control ? L" --native-pe-events-attached" : control_case ? L" --events-attached" : L" --attached");
    for (int index = control_case || shell_case || title_case ? 2 : 1; index < argc; ++index) command += L" " + quote(argv[index]);
    PROCESS_INFORMATION child{};
    check(CreateProcessW(argv[0], command.data(), nullptr, nullptr, FALSE, EXTENDED_STARTUPINFO_PRESENT,
        nullptr, nullptr, &startup.StartupInfo, &child), "Cannot start console launcher in pseudoconsole");

    std::string text;
    bool sent_input = false;
    bool sent_second = false;
    bool released_input = false;
    std::thread reader([&] {
        char buffer[4096];
        DWORD count;
        while (ReadFile(output_reader.get(), buffer, sizeof(buffer), &count, nullptr) && count) {
            text.append(buffer, count);
            if (shell_case) {
                if (!sent_input && text.find(">") != std::string::npos) {
                    const char commands[] = "echo WANI_CMD_CONSOLE^_OK\rexit 37\r";
                    DWORD written;
                    sent_input = WriteFile(input_writer.get(), commands, sizeof(commands) - 1, &written, nullptr) &&
                        written == sizeof(commands) - 1;
                }
                continue;
            }
            if (control_case) {
                const char control = 3;
                DWORD written;
                if (!sent_input && text.find("WANI-CONTROL-READY") != std::string::npos)
                    sent_input = WriteFile(input_writer.get(), &control, 1, &written, nullptr) && written == 1;
                if (!sent_second && text.find("WANI-CONTROL-AGAIN") != std::string::npos)
                    sent_second = WriteFile(input_writer.get(), &control, 1, &written, nullptr) && written == 1;
                if (!released_input && std::wstring_view(argv[4]) == L"blocked" &&
                    text.find("WANI-HANDLER-RAN") != std::string::npos) {
                    const char input_text[] = "x\r";
                    released_input = WriteFile(input_writer.get(), input_text, 2, &written, nullptr) && written == 2;
                }
                continue;
            }
            if (!sent_input && text.find("WANI-INPUT-READY") != std::string::npos) {
                const char keys[] = u8"\u03a9\u4e2d\ransi\rbyte\r";
                DWORD written;
                sent_input = WriteFile(input_writer.get(), keys, sizeof(keys) - 1, &written, nullptr) &&
                    written == sizeof(keys) - 1;
            }
        }
    });
    const DWORD code = child_exit(child, title_case ? 65000 : translated ? 74000 : control_case ? 14000 : 10000);
    console_owner.reset();
    reader.join();
    if (title_case) {
        if (code) {
            std::cerr << "Console title checks failed, child exit " << code << '\n' << text << '\n';
            return 1;
        }
        return 0;
    }
    if (shell_case) {
        if (code != 37 || !sent_input || text.find("WANI_CMD_CONSOLE_OK") == std::string::npos ||
            text.find("Not enough memory") != std::string::npos) {
            std::cerr << "Command processor console check failed, child exit " << code << '\n' << text << '\n';
            return 1;
        }
        return 0;
    }
    if (control_case) {
        const bool defaults = std::wstring_view(argv[4]) == L"default";
        const bool exhausted = std::wstring_view(argv[4]) == L"exhausted";
        const bool fuel = std::wstring_view(argv[4]) == L"fuel";
        const DWORD expected = defaults ? 0xc000013au : exhausted ? ERROR_NOT_ENOUGH_QUOTA : fuel ? 1 : 0;
        if (code != expected || !sent_input || (fuel && text.find("all fuel consumed") == std::string::npos) ||
            (!defaults && !exhausted && !fuel &&
            (!sent_second || text.find("WANI-CONTROL-PASSED") == std::string::npos))) {
            std::cerr << "Control event check failed, child exit " << code << '\n' << text << '\n';
            return 1;
        }
        return 0;
    }
    const auto first_deadline = text.find("Session deadline exceeded");
    if (code || !sent_input || text.find(u8"WANI-W-\u03a9-\u4e2d") == std::string::npos ||
        text.find("WANI-A") == std::string::npos || text.find("WANI-TIMEOUT-READY") == std::string::npos ||
        first_deadline == std::string::npos) {
        std::cerr << "Console stream check failed, child exit " << code << '\n' << text << '\n';
        return 1;
    }
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
