// SPDX-License-Identifier: Apache-2.0
#include "native_context.hpp"
#include <intrin.h>
#include <cstring>

namespace {
// Offsets are checked against Wine's x64 TEB in guest/native-entry.c.
struct View {
    std::uintptr_t process, thread, peb, tls, activation, expansion;
    std::uint32_t error;
    void* slots[64];
};
thread_local View host_view{}, guest_view{};
thread_local bool prepared = false, guest = false;

template<class T> T& at(void* teb, unsigned offset)
{
    return *reinterpret_cast<T*>(static_cast<unsigned char*>(teb) + offset);
}
void read(void* teb, View& view)
{
    view.process = at<std::uintptr_t>(teb, 0x40);
    view.thread = at<std::uintptr_t>(teb, 0x48);
    view.tls = at<std::uintptr_t>(teb, 0x58);
    view.peb = at<std::uintptr_t>(teb, 0x60);
    view.error = at<std::uint32_t>(teb, 0x68);
    view.activation = at<std::uintptr_t>(teb, 0x2c8);
    memcpy(view.slots, static_cast<unsigned char*>(teb) + 0x1480, sizeof(view.slots));
    view.expansion = at<std::uintptr_t>(teb, 0x1780);
}
void write(void* teb, const View& view)
{
    at<std::uintptr_t>(teb, 0x40) = view.process;
    at<std::uintptr_t>(teb, 0x48) = view.thread;
    at<std::uintptr_t>(teb, 0x58) = view.tls;
    at<std::uintptr_t>(teb, 0x60) = view.peb;
    at<std::uint32_t>(teb, 0x68) = view.error;
    at<std::uintptr_t>(teb, 0x2c8) = view.activation;
    memcpy(static_cast<unsigned char*>(teb) + 0x1480, view.slots, sizeof(view.slots));
    at<std::uintptr_t>(teb, 0x1780) = view.expansion;
}
void switch_view(bool target)
{
    auto* teb = reinterpret_cast<void*>(__readgsqword(0x30));
    read(teb, guest ? guest_view : host_view);
    write(teb, target ? guest_view : host_view);
    guest = target;
}
}

namespace wani::host::native {
HostScope::HostScope() : changed_(guest) { if (changed_) switch_view(false); }
HostScope::~HostScope() { if (changed_) switch_view(true); }
GuestScope::GuestScope() : changed_(prepared && !guest) { if (changed_) switch_view(true); }
GuestScope::~GuestScope() { if (changed_) switch_view(false); }
void prepare_thread(void* teb, void** tls)
{
    if (guest || prepared) __fastfail(7);
    read(teb, guest_view);
    if (tls) guest_view.tls = reinterpret_cast<std::uintptr_t>(tls);
    prepared = true;
}
void clear_thread()
{
    if (guest) switch_view(false);
    prepared = false;
}
}

extern "C" void* wani_native_current_teb()
{
    return guest ? reinterpret_cast<void*>(__readgsqword(0x30)) : nullptr;
}
