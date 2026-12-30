#pragma once
#include "broker/machine.hpp"
#include "common/guest_abi.h"
#include <array>
#include <memory>
#include <vector>

namespace wani::host {
class ResourceIdentity {
public:
    explicit ResourceIdentity(const MachineProfile& profile);
    bool scoped() const { return scoped_; }
    std::array<unsigned char, 32> derive(std::uint32_t domain, const void* data, std::uint32_t bytes) const;
    void volume_guid(unsigned drive, std::uint16_t (&output)[49]) const;
    std::uint64_t volume(unsigned drive) const;
    void file(unsigned drive, wani_file_identity& identity, std::uint64_t& index) const;
private:
    bool scoped_;
    std::array<unsigned char, 16> key_{};
};
struct Machine {
    MachineProfile profile;
    wani_machine guest{};
    std::shared_ptr<ResourceIdentity> identities;
    std::vector<unsigned char> network_interfaces;
    std::uint32_t network_status = 0;
};
Machine resolve_machine(const MachineProfile& profile);
MachineProfile probe_machine();
std::uint32_t query_machine(const Machine& machine, std::uint32_t kind, std::uint32_t query,
    void* output, std::uint32_t capacity, std::uint32_t& required);
std::uint32_t machine_time_zone(const Machine& machine, bool dynamic, wani_time_zone& result);
}
