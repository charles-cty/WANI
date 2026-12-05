// SPDX-License-Identifier: Apache-2.0
#include "host/windows/handle.hpp"
#include <chrono>
#include <iostream>
#include <string>
#include <vector>
#include <psapi.h>
#include <algorithm>
#include <cstddef>
#include <iomanip>
#include <filesystem>
#include <fstream>

struct WorkingSetSample {
    struct Point { double milliseconds; std::uint64_t bytes; unsigned processes, failures; };
    std::vector<Point> points;
    std::uint64_t peak_sum = 0;
    unsigned samples = 0, failures = 0;
    void collect(HANDLE job, double milliseconds)
    {
        alignas(JOBOBJECT_BASIC_PROCESS_ID_LIST) unsigned char buffer[
            sizeof(JOBOBJECT_BASIC_PROCESS_ID_LIST) + 255 * sizeof(ULONG_PTR)]{};
        auto* list = reinterpret_cast<JOBOBJECT_BASIC_PROCESS_ID_LIST*>(buffer);
        if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList, list, sizeof(buffer), nullptr)) {
            ++failures;
            return;
        }
        std::uint64_t total = 0;
        const auto before = failures;
        for (DWORD i = 0; i < list->NumberOfProcessIdsInList; ++i) {
            wani::UniqueHandle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                FALSE, static_cast<DWORD>(list->ProcessIdList[i])));
            PROCESS_MEMORY_COUNTERS counters{};
            if (process && GetProcessMemoryInfo(process.get(), &counters, sizeof(counters))) total += counters.WorkingSetSize;
            else ++failures;
        }
        peak_sum = (std::max)(peak_sum, total);
        points.push_back({milliseconds, total, list->NumberOfProcessIdsInList, failures - before});
        ++samples;
    }
};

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
    const bool sample_memory = std::wstring(argv[1]) == L"--sample-memory";
    const int first = sample_memory ? 3 : 1;
    if (argc <= first) return 2;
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
    for (int index = first; index < argc; ++index) {
        if (index != first) command += L' ';
        command += quote(argv[index]);
    }
    PROCESS_INFORMATION information{};
    const auto begin = std::chrono::steady_clock::now();
    const bool created = CreateProcessW(argv[first], command.data(), nullptr, nullptr, FALSE,
        EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &startup.StartupInfo, &information) != 0;
    DeleteProcThreadAttributeList(attributes);
    if (!created) return 3;
    wani::UniqueHandle process(information.hProcess), thread(information.hThread);
    WorkingSetSample working_set;
    if (sample_memory) {
        for (;;) {
            working_set.collect(job.get(), std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - begin).count());
            const auto status = WaitForSingleObject(process.get(), 5);
            if (status == WAIT_OBJECT_0) break;
            if (status != WAIT_TIMEOUT || std::chrono::steady_clock::now() - begin > std::chrono::minutes(5)) return 4;
        }
    } else if (WaitForSingleObject(process.get(), 300000) != WAIT_OBJECT_0) return 4;
    const auto milliseconds = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - begin).count();
    DWORD exit = 0;
    if (!GetExitCodeProcess(process.get(), &exit) || exit) {
        std::cerr << "Measured process failed with exit code " << exit << '\n';
        return 5;
    }
    if (!QueryInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr)) return 3;
    JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION accounting{};
    if (!QueryInformationJobObject(job.get(), JobObjectBasicAndIoAccountingInformation,
        &accounting, sizeof(accounting), nullptr)) return 3;
    const auto& cpu = accounting.BasicInfo;
    if (sample_memory) {
        std::ofstream output{std::filesystem::path(argv[2])};
        output.imbue(std::locale::classic());
        output << "elapsed_ms,working_set_sum_bytes,processes,failures\n" << std::setprecision(12);
        for (const auto& point : working_set.points)
            output << point.milliseconds << ',' << point.bytes << ',' << point.processes << ',' << point.failures << '\n';
        output.close();
        if (!output) return 6;
    }
    std::cout.imbue(std::locale::classic());
    std::cout << std::setprecision(12) << "{\"schema\":1,\"elapsed_ms\":" << milliseconds
        << ",\"peak_job_commit_bytes\":" << limits.PeakJobMemoryUsed
        << ",\"user_ms\":" << cpu.TotalUserTime.QuadPart / 10000.0
        << ",\"kernel_ms\":" << cpu.TotalKernelTime.QuadPart / 10000.0
        << ",\"page_faults\":" << cpu.TotalPageFaultCount << ",\"processes\":" << cpu.TotalProcesses
        << ",\"read_bytes\":" << accounting.IoInfo.ReadTransferCount
        << ",\"write_bytes\":" << accounting.IoInfo.WriteTransferCount
        << ",\"sampled_working_set_sum_peak_bytes\":" << working_set.peak_sum
        << ",\"working_set_samples\":" << working_set.samples
        << ",\"working_set_sample_failures\":" << working_set.failures << "}\n";
    return 0;
}
