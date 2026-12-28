// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>

namespace wani::host::native {
// Guest PE execution uses the guest TEB view. PAL services use the host view.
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
