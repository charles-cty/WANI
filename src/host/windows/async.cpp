// SPDX-License-Identifier: Apache-2.0
#include "host/async.hpp"
#include "native.hpp"
#include "handle.hpp"
#include "nt_io.hpp"
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace wani::host {
namespace {
struct Packet : OVERLAPPED {
    std::mutex lock;
    std::condition_variable changed;
    HANDLE event;
    bool done = false;
    explicit Packet(HANDLE notify) : OVERLAPPED{}, event(notify) {}
};
}

struct AsyncPort::State {
    UniqueHandle port;
    std::thread consumer;
    State() : port(CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1))
    {
        if (!port) throw std::runtime_error("Cannot create disk completion port");
        consumer = std::thread([this] {
            for (;;) {
                DWORD count;
                ULONG_PTR key;
                OVERLAPPED* record = nullptr;
                GetQueuedCompletionStatus(port.get(), &count, &key, &record, INFINITE);
                if (!record) return;
                auto& packet = *static_cast<Packet*>(record);
                // Hold the lock through both notifications. Collection can
                // release the native record as soon as the lock is free.
                std::lock_guard<std::mutex> guard(packet.lock);
                packet.done = true;
                SetEvent(packet.event);
                packet.changed.notify_one();
            }
        });
    }
    ~State()
    {
        if (!PostQueuedCompletionStatus(port.get(), 0, 0, nullptr)) port.reset();
        consumer.join();
    }
};

AsyncPort::AsyncPort() : state_(std::make_unique<State>()) {}
AsyncPort::~AsyncPort() = default;
std::uint32_t AsyncPort::attach(const File& file)
{
    if (CreateIoCompletionPort(NativeAccess::get(file.object_), state_->port.get(), 1, 0)) return 0;
    return WANI_STATUS_WIN32 | (GetLastError() & UINT16_MAX);
}

struct AsyncTransfer::State {
    HANDLE file;
    Packet packet;
    std::vector<unsigned char> data;
    bool pending = false;
    State(HANDLE source, HANDLE event, std::uint32_t length) : file(source), packet(event), data(length) {}
};

AsyncTransfer::AsyncTransfer(const File& file, const Object& event, std::uint32_t length)
    : state_(std::make_unique<State>(NativeAccess::get(file.object_), NativeAccess::get(event), length)) {}

AsyncTransfer::~AsyncTransfer()
{
    if (state_->pending) finish(true, nullptr);
}

std::uint32_t AsyncTransfer::start(const void* input, std::uint64_t offset)
{
    auto& state = *state_;
    const auto length = static_cast<ULONG>(state.data.size());
    if (input) std::memcpy(state.data.data(), input, length);
    LARGE_INTEGER at{};
    at.QuadPart = static_cast<LONGLONG>(offset);
    OVERLAPPED* record = &state.packet;
    static_assert(offsetof(OVERLAPPED, InternalHigh) == offsetof(IO_STATUS_BLOCK, Information));
    auto io = reinterpret_cast<IO_STATUS_BLOCK*>(record);
    // A successful inline transfer also queues a packet. Only a failed
    // submission returns without transferring ownership to the port.
    const NTSTATUS status = input ?
        NtWriteFile(state.file, nullptr, nullptr, record, io, state.data.data(), length, &at, nullptr) :
        NtReadFile(state.file, nullptr, nullptr, record, io, state.data.data(), length, &at, nullptr);
    if (status < 0) return static_cast<std::uint32_t>(status);
    state.pending = true;
    return 0;
}

FileResult AsyncTransfer::finish(bool cancel, void* output)
{
    auto& state = *state_;
    auto& packet = state.packet;
    std::unique_lock<std::mutex> guard(packet.lock);
    if (!packet.done) {
        if (!cancel) return {0x103u};
        CancelIoEx(state.file, &packet);
        packet.changed.wait(guard, [&] { return packet.done; });
    }
    state.pending = false;
    if (packet.InternalHigh > state.data.size()) throw std::runtime_error("Invalid disk completion byte count");
    const auto count = static_cast<std::uint32_t>(packet.InternalHigh);
    if (output && count) std::memcpy(output, state.data.data(), count);
    return {static_cast<std::uint32_t>(packet.Internal), count};
}
}
