// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>

namespace wani::host::native {
// Only the PE execution target changes the active TEB view. SDK-linked programs
// retain their existing thread contract.
class HostScope {
public:
    HostScope();
    ~HostScope();
    HostScope(const HostScope&) = delete;
    HostScope& operator=(const HostScope&) = delete;
private:
    bool changed_;
};
class GuestScope {
public:
    GuestScope();
    ~GuestScope();
    GuestScope(const GuestScope&) = delete;
    GuestScope& operator=(const GuestScope&) = delete;
private:
    bool changed_;
};
void prepare_thread(void* guest_teb, void** tls);
void clear_thread();
}
