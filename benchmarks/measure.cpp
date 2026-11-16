// SPDX-License-Identifier: Apache-2.0
#include "host/windows/handle.hpp"
#include <chrono>
#include <iostream>
#include <string>
#include <vector>

// Quote one argument according to the Windows C runtime command-line rules.
std::wstring quote(const wchar_t* argument)
{
    std::wstring result = L"\"";
    unsigned slashes = 0;
    for (const wchar_t* cursor = argument; *cursor; ++cursor) {
        if (*cursor == L'\\') { ++slashes; continue; }
        result.append(slashes * (*cursor == L'"' ? 2 : 1), L'\\');
        slashes = 0;
        if (*cursor == L'"') result += L'\\';
        result += *cursor;
    }
    result.append(slashes * 2, L'\\');
    return result + L'"';
}

int wmain(int argc, wchar_t** argv)
{
    if (argc < 2) return 2;
    wani::UniqueHandle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job || !SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits))) return 3;
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<unsigned char> storage(size);
    auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(attributes, 1, 0, &size)) return 3;
    HANDLE job_handle = job.get();
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
        &job_handle, sizeof(job_handle), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(attributes);
        return 3;
    }
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attributes;
    std::wstring command;
    for (int index = 1; index < argc; ++index) {
        if (index != 1) command += L' ';
        command += quote(argv[index]);
    }
    PROCESS_INFORMATION information{};
    const auto begin = std::chrono::steady_clock::now();
    const bool created = CreateProcessW(argv[1], command.data(), nullptr, nullptr, FALSE,
        EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &startup.StartupInfo, &information) != 0;
    DeleteProcThreadAttributeList(attributes);
    if (!created) return 3;
    wani::UniqueHandle process(information.hProcess), thread(information.hThread);
    if (WaitForSingleObject(process.get(), 60000) != WAIT_OBJECT_0) return 4;
    const auto milliseconds = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - begin).count();
    DWORD exit = 0;
    if (!GetExitCodeProcess(process.get(), &exit) || exit) return 5;
    if (!QueryInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr)) return 3;
    std::cout << milliseconds << ',' << limits.PeakJobMemoryUsed << '\n';
    return 0;
}
