// SPDX-License-Identifier: Apache-2.0
#define WIN32_NO_STATUS
#include <windows.h>
#include <winternl.h>
#undef WIN32_NO_STATUS
#include "ntapi_trace.hpp"
#include "memory_access.hpp"
#include "native_context.hpp"
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

extern "C" void wani_ntapi_trace_thunk();

namespace wani::host::native {
namespace {

enum ParamKind : std::uint8_t {
    PARAM_SCALAR = 0,
    PARAM_HANDLE,
    PARAM_HANDLE_OUT,
    PARAM_OBJECT_ATTRIBUTES,
    PARAM_UNICODE_STRING,
    PARAM_UNICODE_STRING_OUT,
    PARAM_IO_STATUS_BLOCK,
    PARAM_LARGE_INTEGER,
    PARAM_LARGE_INTEGER_OUT,
    PARAM_CLIENT_ID,
    PARAM_LUID_OUT,
    PARAM_U8_OUT,
    PARAM_U16_OUT,
    PARAM_U32_OUT,
    PARAM_U32_INOUT,
    PARAM_U64_OUT,
    PARAM_U64_INOUT,
    PARAM_PTR_OUT,
    PARAM_PTR_INOUT,
    PARAM_IN_BUFFER,
    PARAM_OUT_BUFFER,
    PARAM_POINTER,
};

enum ParamDir : std::uint8_t {
    DIR_IN = 1,
    DIR_OUT = 2,
    DIR_INOUT = 3,
};

enum ParamFlags : std::uint8_t {
    PARAM_FLAG_LEN_IS_PTR = 1 << 0,
    PARAM_FLAG_ACTUAL_FROM_IOSB = 1 << 1,
    PARAM_FLAG_OPTIONAL = 1 << 2,
};

enum ApiFlags : std::uint8_t {
    API_FLAG_SKIP_TRAMPOLINE = 1 << 0,
    API_FLAG_ASYNC_CAPABLE = 1 << 1,
    API_FLAG_NON_NTSTATUS = 1 << 2,
    API_FLAG_USER_MODE_ONLY = 1 << 3,
};

struct ParamSpec {
    ParamKind kind;
    ParamDir dir;
    std::int8_t len_arg;
    std::int8_t actual_len_arg;
    std::uint16_t fixed_size;
    std::uint8_t flags;
};

struct NtapiTraceSpec {
    std::uint16_t id;
    const char* name;
    std::uint8_t arity;
    std::uint8_t flags;
    ParamSpec params[16];
};

#include "ntapi_trace_table.inc"

struct TraceFrame {
    std::uint64_t seq;
    std::uint64_t ts_enter;
    std::uint32_t depth;
    std::uint8_t phase;
    std::uint8_t active;
    std::uint16_t reserved;
    std::string* entry_json;
    std::uint64_t buffer_capacities[16];
};
static_assert(sizeof(TraceFrame) <= 160, "TraceFrame must fit in thunk scratch slot");

constexpr std::size_t kStubStride = 32;

HANDLE trace_handle = nullptr;
std::mutex write_lock;
std::atomic<std::uint64_t> sequence_counter{0};
std::atomic<std::uint8_t> current_phase{0}; // 0=init, 1=main, 2=exit
unsigned char* stub_pool = nullptr;
std::size_t stub_pool_bytes = 0;
std::unordered_map<std::uintptr_t, std::uintptr_t> target_to_stub;
struct PendingStub {
    std::uint16_t id;
    std::uint8_t arity;
    std::uintptr_t target;
};
std::vector<PendingStub> pending_stubs;

thread_local bool in_tracer = false;
thread_local std::uint32_t thread_depth = 0;

std::uint64_t now_ticks()
{
    LARGE_INTEGER counter{};
    QueryPerformanceCounter(&counter);
    return static_cast<std::uint64_t>(counter.QuadPart);
}

const char* phase_name(std::uint8_t phase)
{
    switch (phase) {
    case 1: return "main";
    case 2: return "exit";
    default: return "init";
    }
}

void write_line(const std::string& line)
{
    if (!trace_handle || line.empty()) return;
    std::lock_guard<std::mutex> lock(write_lock);
    const char* data = line.data();
    std::size_t remaining = line.size();
    while (remaining > 0) {
        DWORD written = 0;
        const DWORD chunk = static_cast<DWORD>((std::min)(remaining, std::size_t{65536}));
        if (!WriteFile(trace_handle, data, chunk, &written, nullptr) || written == 0) break;
        data += written;
        remaining -= written;
    }
}

void append_hex_u64(std::string& out, std::uint64_t value)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "\"0x%llx\"", static_cast<unsigned long long>(value));
    out += buf;
}

void append_status(std::string& out, std::uint32_t status)
{
    char buf[16];
    std::snprintf(buf, sizeof(buf), "\"%08x\"", static_cast<unsigned>(status));
    out += buf;
}

void append_json_escaped(std::string& out, const char* text, std::size_t len)
{
    out.push_back('"');
    for (std::size_t i = 0; i < len; ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char esc[8];
                std::snprintf(esc, sizeof(esc), "\\u%04x", c);
                out += esc;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    out.push_back('"');
}

void append_utf16_as_json(std::string& out, const wchar_t* wide_text, std::size_t wchar_count)
{
    if (!wchar_count) {
        out += "\"\"";
        return;
    }
    const int needed = WideCharToMultiByte(CP_UTF8, 0, wide_text, static_cast<int>(wchar_count), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        out += "\"\"";
        return;
    }
    std::string utf8(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide_text, static_cast<int>(wchar_count), utf8.data(), needed, nullptr, nullptr);
    append_json_escaped(out, utf8.data(), utf8.size());
}

void append_bytes_hex(std::string& out, const unsigned char* data, std::size_t count)
{
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    out.reserve(out.size() + count * 2 + 1);
    for (std::size_t i = 0; i < count; ++i) {
        out.push_back(kHex[data[i] >> 4]);
        out.push_back(kHex[data[i] & 0x0f]);
    }
    out.push_back('"');
}

template <class T>
bool safe_read(std::uint64_t address, T& value)
{
    if (!address) return false;
    return read_guest_bytes(&value, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)), sizeof(T)) == 0;
}

bool read_unicode_string(std::uint64_t us_addr, std::string& out_json)
{
    UNICODE_STRING us{};
    if (!safe_read(us_addr, us)) return false;
    const std::size_t byte_len = (std::min)(static_cast<std::size_t>(us.Length), kNtapiMaxCaptureBytes * 2);
    const std::size_t wchars = byte_len / sizeof(wchar_t);
    std::vector<wchar_t> buf(wchars);
    if (wchars > 0) {
        if (!us.Buffer || read_guest_bytes(buf.data(), us.Buffer, wchars * sizeof(wchar_t)) != 0)
            return false;
    }
    append_utf16_as_json(out_json, buf.data(), wchars);
    return true;
}

bool status_allows_output_capture(std::uint32_t status)
{
    return (status & 0x80000000u) == 0 ||
        status == 0x80000005u || // STATUS_BUFFER_OVERFLOW
        status == 0xc0000004u || // STATUS_INFO_LENGTH_MISMATCH
        status == 0xc0000023u;   // STATUS_BUFFER_TOO_SMALL
}

std::size_t resolve_buffer_len(const NtapiTraceSpec& spec, const ParamSpec& p, const std::uint64_t* args,
    bool on_leave, const std::uint64_t* buffer_capacities = nullptr)
{
    std::uint64_t total = 0;
    bool got_actual = false;
    if (on_leave && p.actual_len_arg >= 0 && p.actual_len_arg < spec.arity) {
        const std::uint64_t ref_addr = args[p.actual_len_arg];
        if (ref_addr) {
            if (p.flags & PARAM_FLAG_ACTUAL_FROM_IOSB) {
                IO_STATUS_BLOCK iosb{};
                if (safe_read(ref_addr, iosb)) {
                    total = static_cast<std::uint64_t>(iosb.Information);
                    got_actual = true;
                }
            } else {
                const ParamKind rk = spec.params[p.actual_len_arg].kind;
                if (rk == PARAM_U64_OUT || rk == PARAM_U64_INOUT) {
                    std::uint64_t u64 = 0;
                    if (safe_read(ref_addr, u64)) { total = u64; got_actual = true; }
                } else {
                    std::uint32_t u32 = 0;
                    if (safe_read(ref_addr, u32)) { total = u32; got_actual = true; }
                }
            }
        }
    }
    std::uint64_t capacity = p.fixed_size;
    if (buffer_capacities) {
        capacity = buffer_capacities[&p - spec.params];
    } else if (p.len_arg >= 0 && p.len_arg < spec.arity) {
        if (p.flags & PARAM_FLAG_LEN_IS_PTR) {
            const ParamKind lk = spec.params[p.len_arg].kind;
            if (lk == PARAM_U64_OUT || lk == PARAM_U64_INOUT) {
                std::uint64_t u64 = 0;
                if (safe_read(args[p.len_arg], u64)) capacity = u64;
            } else {
                std::uint32_t u32 = 0;
                if (safe_read(args[p.len_arg], u32)) capacity = u32;
            }
        } else {
            capacity = args[p.len_arg] & 0xFFFFFFFFull;
        }
    }
    if (on_leave && got_actual) {
        if (total > capacity) total = capacity;
        return static_cast<std::size_t>(total);
    }
    return static_cast<std::size_t>(capacity);
}

void serialize_params(std::string& out, const NtapiTraceSpec& spec, const std::uint64_t* args,
    bool on_leave, std::uint32_t status, const std::uint64_t* buffer_capacities = nullptr)
{
    out.push_back('[');
    bool first = true;
    const bool allow_out = !on_leave || (spec.flags & API_FLAG_NON_NTSTATUS) || status_allows_output_capture(status);
    for (std::uint8_t i = 0; i < spec.arity; ++i) {
        const ParamSpec& p = spec.params[i];
        const bool want = on_leave ? (p.dir == DIR_OUT || p.dir == DIR_INOUT)
                                   : (p.dir == DIR_IN || p.dir == DIR_INOUT);
        if (!want) continue;
        if (!first) out.push_back(',');
        first = false;

        const std::uint64_t raw = args[i];
        out += "{\"i\":";
        out += std::to_string(i);
        out += ",\"raw\":";
        append_hex_u64(out, raw);

        if (on_leave && !allow_out) {
            out += ",\"skipped\":true}";
            continue;
        }

        switch (p.kind) {
        case PARAM_SCALAR:
        case PARAM_HANDLE:
        case PARAM_POINTER:
            break;
        case PARAM_HANDLE_OUT:
        case PARAM_PTR_OUT:
        case PARAM_PTR_INOUT:
        case PARAM_U64_OUT:
        case PARAM_U64_INOUT: {
            if (raw) {
                std::uint64_t val = 0;
                if (safe_read(raw, val)) {
                    out += ",\"val\":";
                    append_hex_u64(out, val);
                } else {
                    out += ",\"fault\":true";
                }
            }
            break;
        }
        case PARAM_U32_OUT:
        case PARAM_U32_INOUT: {
            if (raw) {
                std::uint32_t val = 0;
                if (safe_read(raw, val)) {
                    out += ",\"val\":";
                    append_hex_u64(out, val);
                } else {
                    out += ",\"fault\":true";
                }
            }
            break;
        }
        case PARAM_U16_OUT: {
            if (raw) {
                std::uint16_t val = 0;
                if (safe_read(raw, val)) {
                    out += ",\"val\":";
                    append_hex_u64(out, val);
                } else {
                    out += ",\"fault\":true";
                }
            }
            break;
        }
        case PARAM_U8_OUT: {
            if (raw) {
                std::uint8_t val = 0;
                if (safe_read(raw, val)) {
                    out += ",\"val\":";
                    append_hex_u64(out, val);
                } else {
                    out += ",\"fault\":true";
                }
            }
            break;
        }
        case PARAM_LARGE_INTEGER:
        case PARAM_LARGE_INTEGER_OUT: {
            if (raw) {
                std::int64_t val = 0;
                if (safe_read(raw, val)) {
                    out += ",\"i64\":";
                    out += std::to_string(val);
                } else {
                    out += ",\"fault\":true";
                }
            }
            break;
        }
        case PARAM_LUID_OUT: {
            if (raw) {
                LUID val{};
                if (safe_read(raw, val)) {
                    out += ",\"low\":";
                    out += std::to_string(val.LowPart);
                    out += ",\"high\":";
                    out += std::to_string(val.HighPart);
                } else {
                    out += ",\"fault\":true";
                }
            }
            break;
        }
        case PARAM_CLIENT_ID: {
            if (raw) {
                CLIENT_ID cid{};
                if (safe_read(raw, cid)) {
                    out += ",\"pid\":";
                    append_hex_u64(out, reinterpret_cast<std::uintptr_t>(cid.UniqueProcess));
                    out += ",\"tid\":";
                    append_hex_u64(out, reinterpret_cast<std::uintptr_t>(cid.UniqueThread));
                } else {
                    out += ",\"fault\":true";
                }
            }
            break;
        }
        case PARAM_IO_STATUS_BLOCK: {
            if (raw) {
                IO_STATUS_BLOCK iosb{};
                if (safe_read(raw, iosb)) {
                    out += ",\"iosb_status\":";
                    append_status(out, static_cast<std::uint32_t>(iosb.Status));
                    out += ",\"iosb_info\":";
                    out += std::to_string(static_cast<unsigned long long>(iosb.Information));
                } else {
                    out += ",\"fault\":true";
                }
            }
            break;
        }
        case PARAM_UNICODE_STRING:
        case PARAM_UNICODE_STRING_OUT: {
            if (raw) {
                std::string text;
                if (read_unicode_string(raw, text)) {
                    out += ",\"str\":";
                    out += text;
                } else {
                    out += ",\"fault\":true";
                }
            }
            break;
        }
        case PARAM_OBJECT_ATTRIBUTES: {
            if (raw) {
                OBJECT_ATTRIBUTES oa{};
                if (safe_read(raw, oa)) {
                    out += ",\"root\":";
                    append_hex_u64(out, reinterpret_cast<std::uintptr_t>(oa.RootDirectory));
                    out += ",\"attr\":";
                    append_hex_u64(out, oa.Attributes);
                    if (oa.ObjectName) {
                        std::string path;
                        if (read_unicode_string(reinterpret_cast<std::uintptr_t>(oa.ObjectName), path)) {
                            out += ",\"path\":";
                            out += path;
                        } else {
                            out += ",\"path_fault\":true";
                        }
                    }
                } else {
                    out += ",\"fault\":true";
                }
            }
            break;
        }
        case PARAM_IN_BUFFER:
        case PARAM_OUT_BUFFER: {
            if (raw) {
                const std::size_t total_len = resolve_buffer_len(spec, p, args, on_leave, buffer_capacities);
                const std::size_t cap = (std::min)(total_len, kNtapiMaxCaptureBytes);
                out += ",\"total_len\":";
                out += std::to_string(total_len);
                if (total_len > cap) out += ",\"truncated\":true";
                if (cap > 0) {
                    unsigned char buf[kNtapiMaxCaptureBytes];
                    if (read_guest_bytes(buf, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(raw)), cap) == 0) {
                        out += ",\"hex\":";
                        append_bytes_hex(out, buf, cap);
                    } else {
                        out += ",\"fault\":true";
                    }
                } else {
                    out += ",\"hex\":\"\"";
                }
            }
            break;
        }
        }
        out.push_back('}');
    }
    out.push_back(']');
}

const NtapiTraceSpec* find_spec_by_name(const char* export_name)
{
    if (!export_name) return nullptr;
    std::string normalized(export_name);
    if (normalized.size() >= 3 && normalized[0] == 'Z' && normalized[1] == 'w' &&
        normalized[2] >= 'A' && normalized[2] <= 'Z') {
        normalized[0] = 'N';
        normalized[1] = 't';
    }
    if (normalized.size() < 3 || normalized[0] != 'N' || normalized[1] != 't') return nullptr;
    for (const auto& spec : kNtapiTraceSpecs) {
        if (normalized == spec.name) return &spec;
    }
    return nullptr;
}

const NtapiTraceSpec* find_spec_by_id(std::uint32_t id)
{
    constexpr std::size_t count = sizeof(kNtapiTraceSpecs) / sizeof(kNtapiTraceSpecs[0]);
    if (id == 0 || id > count) return nullptr;
    return &kNtapiTraceSpecs[id - 1];
}

} // namespace

void ntapi_trace_set_handle(std::uint64_t handle)
{
    trace_handle = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(handle));
}

bool ntapi_trace_enabled()
{
    return trace_handle != nullptr;
}

void ntapi_trace_register_export(const char* export_name, std::uintptr_t target_address)
{
    if (!trace_handle || !export_name || !target_address) return;
    const auto* spec = find_spec_by_name(export_name);
    if (!spec || (spec->flags & API_FLAG_SKIP_TRAMPOLINE)) return;
    if (target_to_stub.count(target_address)) return;
    target_to_stub.emplace(target_address, 0);
    pending_stubs.push_back({spec->id, spec->arity, target_address});
}

void ntapi_trace_finalize_stubs()
{
    if (!trace_handle || pending_stubs.empty()) return;
    const std::size_t raw_bytes = pending_stubs.size() * kStubStride;
    stub_pool_bytes = (raw_bytes + 4095) & ~std::size_t{4095};
    stub_pool = static_cast<unsigned char*>(
        VirtualAlloc(nullptr, stub_pool_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!stub_pool) {
        target_to_stub.clear();
        pending_stubs.clear();
        return;
    }
    std::memset(stub_pool, 0xCC, stub_pool_bytes);
    const std::uint64_t thunk_addr = reinterpret_cast<std::uintptr_t>(&wani_ntapi_trace_thunk);
    for (std::size_t i = 0; i < pending_stubs.size(); ++i) {
        unsigned char* p = stub_pool + i * kStubStride;
        const auto& item = pending_stubs[i];
        const std::uint32_t packed = (static_cast<std::uint32_t>(item.arity) << 16) | item.id;
        const std::uint64_t target = static_cast<std::uint64_t>(item.target);
        // mov r10d, imm32 (41 BA <imm32>)
        p[0] = 0x41; p[1] = 0xBA;
        std::memcpy(p + 2, &packed, 4);
        // mov r11, imm64 (49 BB <imm64>)
        p[6] = 0x49; p[7] = 0xBB;
        std::memcpy(p + 8, &target, 8);
        // mov rax, imm64 (48 B8 <imm64>)
        p[16] = 0x48; p[17] = 0xB8;
        std::memcpy(p + 18, &thunk_addr, 8);
        // jmp rax (FF E0)
        p[26] = 0xFF; p[27] = 0xE0;
        target_to_stub[item.target] = reinterpret_cast<std::uintptr_t>(p);
    }
    pending_stubs.clear();
    DWORD previous = 0;
    VirtualProtect(stub_pool, stub_pool_bytes, PAGE_EXECUTE_READ, &previous);
    FlushInstructionCache(GetCurrentProcess(), stub_pool, stub_pool_bytes);
}

std::uintptr_t ntapi_trace_redirect(std::uintptr_t target_address)
{
    if (!trace_handle || !stub_pool) return target_address;
    const auto it = target_to_stub.find(target_address);
    return (it != target_to_stub.end() && it->second) ? it->second : target_address;
}

void ntapi_trace_scope_begin(const wchar_t* image_path)
{
    if (!trace_handle) return;
    current_phase.store(1, std::memory_order_release);
    std::string line;
    line.reserve(256);
    line += "{\"kind\":\"scope\",\"phase\":\"begin\",\"pid\":";
    line += std::to_string(GetCurrentProcessId());
    line += ",\"tid\":";
    line += std::to_string(GetCurrentThreadId());
    line += ",\"ts\":";
    line += std::to_string(now_ticks());
    line += ",\"image\":";
    if (image_path) append_utf16_as_json(line, image_path, std::wcslen(image_path));
    else line += "\"\"";
    line += "}\n";
    write_line(line);
}

void ntapi_trace_scope_end(int exit_code)
{
    if (!trace_handle) return;
    std::uint8_t expected = 1;
    if (!current_phase.compare_exchange_strong(expected, 2, std::memory_order_acq_rel)) return;
    std::string line;
    line.reserve(160);
    line += "{\"kind\":\"scope\",\"phase\":\"end\",\"pid\":";
    line += std::to_string(GetCurrentProcessId());
    line += ",\"tid\":";
    line += std::to_string(GetCurrentThreadId());
    line += ",\"ts\":";
    line += std::to_string(now_ticks());
    line += ",\"exit_code\":";
    line += std::to_string(exit_code);
    line += "}\n";
    write_line(line);
}

} // namespace wani::host::native

extern "C" void wani_ntapi_trace_enter(std::uint32_t api_id, const std::uint64_t* args, void* frame_storage)
{
    using namespace wani::host::native;
    auto* frame = static_cast<TraceFrame*>(frame_storage);
    frame->active = 0;
    frame->entry_json = nullptr;
    if (!trace_handle || in_tracer) return;
    const HostScope host;
    in_tracer = true;
    try {
        const auto* spec = find_spec_by_id(api_id);
        if (spec) {
            for (std::uint8_t index = 0; index < spec->arity; ++index) {
                const auto& param = spec->params[index];
                if (param.kind == PARAM_IN_BUFFER || param.kind == PARAM_OUT_BUFFER)
                    frame->buffer_capacities[index] = resolve_buffer_len(*spec, param, args, false);
            }
            frame->seq = sequence_counter.fetch_add(1, std::memory_order_relaxed) + 1;
            frame->ts_enter = now_ticks();
            frame->depth = thread_depth++;
            frame->phase = current_phase.load(std::memory_order_acquire);
            frame->active = 1;
            auto* entry = new std::string();
            entry->reserve(256);
            serialize_params(*entry, *spec, args, false, 0);
            frame->entry_json = entry;
            // Flush entry immediately for terminating calls that may not return.
            if (std::strcmp(spec->name, "NtTerminateProcess") == 0 ||
                std::strcmp(spec->name, "NtTerminateThread") == 0) {
                std::string line;
                line.reserve(320);
                line += "{\"kind\":\"entry\",\"seq\":";
                line += std::to_string(frame->seq);
                line += ",\"pid\":";
                line += std::to_string(GetCurrentProcessId());
                line += ",\"tid\":";
                line += std::to_string(GetCurrentThreadId());
                line += ",\"depth\":";
                line += std::to_string(frame->depth);
                line += ",\"phase\":\"";
                line += phase_name(frame->phase);
                line += "\",\"ts_enter\":";
                line += std::to_string(frame->ts_enter);
                line += ",\"api\":\"";
                line += spec->name;
                line += "\",\"id\":";
                line += std::to_string(spec->id);
                line += ",\"in\":";
                line += *entry;
                line += "}\n";
                write_line(line);
            }
        }
    } catch (...) {
        delete frame->entry_json;
        frame->entry_json = nullptr;
        frame->active = 0;
    }
    in_tracer = false;
}

extern "C" void wani_ntapi_trace_leave(std::uint32_t api_id, const std::uint64_t* args,
    std::uint64_t ret_value, void* frame_storage)
{
    using namespace wani::host::native;
    auto* frame = static_cast<TraceFrame*>(frame_storage);
    if (!frame->active) return;
    const HostScope host;
    in_tracer = true;
    try {
        if (thread_depth > 0) --thread_depth;
        const auto* spec = find_spec_by_id(api_id);
        if (spec && trace_handle) {
            const std::uint32_t status = static_cast<std::uint32_t>(ret_value);
            const bool async_pending = ((spec->flags & API_FLAG_ASYNC_CAPABLE) != 0) &&
                ((spec->flags & API_FLAG_NON_NTSTATUS) == 0) && status == 0x00000103u;
            std::string line;
            line.reserve(512);
            line += "{\"kind\":\"call\",\"seq\":";
            line += std::to_string(frame->seq);
            line += ",\"pid\":";
            line += std::to_string(GetCurrentProcessId());
            line += ",\"tid\":";
            line += std::to_string(GetCurrentThreadId());
            line += ",\"depth\":";
            line += std::to_string(frame->depth);
            line += ",\"phase\":\"";
            line += phase_name(frame->phase);
            line += "\",\"ts_enter\":";
            line += std::to_string(frame->ts_enter);
            line += ",\"ts_leave\":";
            line += std::to_string(now_ticks());
            line += ",\"api\":\"";
            line += spec->name;
            line += "\",\"id\":";
            line += std::to_string(spec->id);
            line += ",\"status\":";
            append_status(line, status);
            line += ",\"ret\":";
            append_hex_u64(line, ret_value);
            line += ",\"async_pending\":";
            line += async_pending ? "true" : "false";
            line += ",\"in\":";
            line += frame->entry_json ? *frame->entry_json : "[]";
            line += ",\"out\":";
            if (async_pending) {
                line += "[]";
            } else {
                serialize_params(line, *spec, args, true, status, frame->buffer_capacities);
            }
            line += "}\n";
            write_line(line);
        }
    } catch (...) {
    }
    delete frame->entry_json;
    frame->entry_json = nullptr;
    frame->active = 0;
    in_tracer = false;
}
