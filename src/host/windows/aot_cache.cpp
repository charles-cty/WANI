// SPDX-License-Identifier: Apache-2.0
#include "host/aot_cache.hpp"
#include "common/protocol.hpp"
#include "handle.hpp"
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <shlobj.h>
#include <array>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <stdexcept>

namespace wani::host {
namespace {
using Clock = std::chrono::steady_clock;
void check(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
double elapsed(Clock::time_point start)
{
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}
struct LocalBytes {
    DATA_BLOB value{};
    ~LocalBytes() { LocalFree(value.pbData); }
};
class Hash {
public:
    Hash() { check(BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &handle_, nullptr, 0, nullptr, 0, 0) >= 0,
        "Cannot create cache hash"); }
    ~Hash() { BCryptDestroyHash(handle_); }
    void add(const void* data, std::size_t bytes)
    {
        check(BCryptHashData(handle_, static_cast<PUCHAR>(const_cast<void*>(data)),
            static_cast<ULONG>(bytes), 0) >= 0, "Cannot hash cache input");
    }
    std::array<unsigned char, 32> finish()
    {
        std::array<unsigned char, 32> result{};
        check(BCryptFinishHash(handle_, result.data(), static_cast<ULONG>(result.size()), 0) >= 0,
            "Cannot finish cache hash");
        return result;
    }
private:
    BCRYPT_HASH_HANDLE handle_ = nullptr;
};
std::string hex(const std::array<unsigned char, 32>& bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (const auto value : bytes) { result += digits[value >> 4]; result += digits[value & 15]; }
    return result;
}
std::filesystem::path default_directory()
{
    PWSTR value = nullptr;
    check(SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr, &value)),
        "Cannot locate the user cache directory");
    const std::filesystem::path result = std::filesystem::path(value) / L"WANI" / L"aot-v1";
    CoTaskMemFree(value);
    return result;
}
UniqueHandle compiler_file()
{
    wchar_t executable[32768];
    const auto size = GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable)));
    check(size && size < std::size(executable), "Cannot locate WANI executable");
    const auto path = std::filesystem::path(executable).parent_path() / L"wani-aot.exe";
    // Keep the compiler immutable until lookup or compilation has completed.
    UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    check(static_cast<bool>(file), "Cannot open the AOT compiler for cache identity");
    return file;
}
std::array<unsigned char, 32> cache_key(HANDLE compiler, const std::vector<unsigned char>& module)
{
    Hash compiler_hash;
    std::array<unsigned char, 65536> buffer;
    DWORD count;
    do {
        check(ReadFile(compiler, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr) != 0,
            "Cannot hash the AOT compiler");
        compiler_hash.add(buffer.data(), count);
    } while (count);
    const auto identity = compiler_hash.finish();
    Hash key;
    constexpr char schema[] = "WANI AOT cache v1 " WANI_ABI_MODULE;
    key.add(schema, sizeof(schema));
    key.add(identity.data(), identity.size());
    key.add(module.data(), module.size());
    return key.finish();
}
CompiledGuest read_entry(HANDLE file, DATA_BLOB& entropy)
{
    LARGE_INTEGER size{};
    check(GetFileSizeEx(file, &size) && size.QuadPart > 0 &&
        size.QuadPart <= max_artifact_bytes + 65536, "Invalid AOT cache size; clear the cache and compile again");
    std::vector<unsigned char> sealed(static_cast<std::size_t>(size.QuadPart));
    DWORD count = 0;
    check(ReadFile(file, sealed.data(), static_cast<DWORD>(sealed.size()), &count, nullptr) && count == sealed.size(),
        "Cannot read AOT cache entry");
    DATA_BLOB input{static_cast<DWORD>(sealed.size()), sealed.data()};
    LocalBytes plain;
    check(CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &plain.value) != 0,
        "AOT cache authentication failed; clear the cache and compile again");
    check(plain.value.cbData > sizeof(std::uint32_t) && plain.value.cbData <= max_artifact_bytes + sizeof(std::uint32_t),
        "Invalid AOT cache payload");
    CompiledGuest result{};
    std::memcpy(&result.address_bits, plain.value.pbData, sizeof(result.address_bits));
    result.creates_processes = (result.address_bits & 0x100) != 0;
    result.address_bits &= ~0x100u;
    check(result.address_bits == 32 || result.address_bits == 64, "Invalid cached AOT width");
    result.artifact.assign(plain.value.pbData + sizeof(result.address_bits), plain.value.pbData + plain.value.cbData);
    return result;
}
void store_entry(const std::filesystem::path& path, const CompiledGuest& guest, DATA_BLOB& entropy)
{
    std::vector<unsigned char> bytes(sizeof(guest.address_bits) + guest.artifact.size());
    const auto metadata = guest.address_bits | (guest.creates_processes ? 0x100u : 0u);
    std::memcpy(bytes.data(), &metadata, sizeof(metadata));
    std::memcpy(bytes.data() + sizeof(guest.address_bits), guest.artifact.data(), guest.artifact.size());
    DATA_BLOB input{static_cast<DWORD>(bytes.size()), bytes.data()};
    LocalBytes sealed;
    check(CryptProtectData(&input, L"WANI AOT", &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &sealed.value) != 0,
        "Cannot protect AOT cache entry");
    std::array<unsigned char, 32> nonce{};
    check(BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0,
        "Cannot create AOT cache temporary name");
    const auto temporary = path.parent_path() / (hex(nonce) + ".tmp");
    try {
        UniqueHandle file(CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        check(static_cast<bool>(file), "Cannot create AOT cache entry");
        DWORD count;
        check(WriteFile(file.get(), sealed.value.pbData, sealed.value.cbData, &count, nullptr) && count == sealed.value.cbData,
            "Cannot write AOT cache entry");
        file.reset();
        // Serialize replacement of one directory entry. Windows can reject
        // simultaneous replacement even when every reader permits deletion.
        auto lock_path = path;
        lock_path.replace_extension(L".lock");
        UniqueHandle publication(CreateFileW(lock_path.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
        check(static_cast<bool>(publication), "Cannot open AOT publication lock");
        OVERLAPPED range{};
        check(LockFileEx(publication.get(), LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &range) != 0,
            "Cannot acquire AOT publication lock");
        check(MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != 0,
            "Cannot publish AOT cache entry");
    } catch (...) { DeleteFileW(temporary.c_str()); throw; }
}
}

std::string file_sha256(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    check(static_cast<bool>(input), "Cannot open a package component");
    Hash hash;
    std::array<char, 65536> buffer;
    while (input.read(buffer.data(), buffer.size()) || input.gcount())
        hash.add(buffer.data(), static_cast<std::size_t>(input.gcount()));
    check(input.eof(), "Cannot read a package component");
    return hex(hash.finish());
}

CompiledGuest prepare_aot(const std::vector<unsigned char>& module, const AotOptions& options, RunMetrics& metrics,
    std::uint32_t timeout_ms, std::shared_ptr<Cancellation> cancellation, std::shared_ptr<ProcessGroup> group)
{
    check(!cancellation || !cancellation->cancelled(), "AOT preparation cancelled");
    const auto start = Clock::now();
    UniqueHandle compiler;
    std::filesystem::path path;
    std::array<unsigned char, 32> key{};
    DATA_BLOB entropy{static_cast<DWORD>(key.size()), key.data()};
    if (options.policy != CachePolicy::off) {
        compiler = compiler_file();
        key = cache_key(compiler.get(), module);
        const auto directory = options.directory.empty() ? default_directory() : options.directory;
        path = directory / (hex(key) + ".aot");
        UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
        if (file) {
            auto result = read_entry(file.get(), entropy);
            check(!cancellation || !cancellation->cancelled(), "AOT preparation cancelled");
            metrics.cache = "hit";
            metrics.prepare_ms = elapsed(start);
            metrics.artifact_bytes = result.artifact.size();
            metrics.address_bits = result.address_bits;
            return result;
        }
        const auto error = GetLastError();
        check(error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND, "Cannot open AOT cache entry");
        check(options.policy != CachePolicy::require, "Required AOT cache entry is missing");
        std::filesystem::create_directories(directory);
    }
    const auto compiling = Clock::now();
    auto result = compile_aot(module, timeout_ms, false, cancellation, std::move(group));
    check(!cancellation || !cancellation->cancelled(), "AOT preparation cancelled");
    metrics.compile_ms = elapsed(compiling);
    metrics.cache = options.policy == CachePolicy::off ? "off" : "miss";
    if (options.policy != CachePolicy::off) store_entry(path, result, entropy);
    metrics.prepare_ms = elapsed(start);
    metrics.artifact_bytes = result.artifact.size();
    metrics.address_bits = result.address_bits;
    return result;
}

void write_metrics(const std::filesystem::path& path, const RunMetrics& metrics)
{
    if (path.empty()) return;
    std::ofstream output(path, std::ios::trunc);
    output.imbue(std::locale::classic());
    output << std::setprecision(12) << "{\"schema\":1,\"cache\":\"" << metrics.cache
        << "\",\"address_bits\":" << metrics.address_bits << ",\"artifact_bytes\":" << metrics.artifact_bytes
        << ",\"module_ms\":" << metrics.module_ms << ",\"prepare_ms\":" << metrics.prepare_ms
        << ",\"compile_ms\":" << metrics.compile_ms << ",\"worker_ms\":" << metrics.worker_ms << "}\n";
    output.close();
    check(static_cast<bool>(output), "Cannot write runtime metrics");
}
}
