#pragma once
#include "common/machine.h"
#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <string>

namespace wani {
struct MachineProfile {
#define WANI_MACHINE_UINT(name, key, value, minimum, maximum) std::uint32_t name = value;
#define WANI_MACHINE_STRING(name, key, value, capacity) std::string name = value;
#include "common/machine_fields.inc"
#undef WANI_MACHINE_UINT
#undef WANI_MACHINE_STRING
};
MachineProfile read_machine(std::istream& input);
MachineProfile load_machine(const std::filesystem::path& path);
void write_machine(std::ostream& output, const MachineProfile& profile);
void validate_machine(const MachineProfile& profile, bool supported = true);
void diff_machine(std::ostream& output, const MachineProfile& left, const MachineProfile& right);
}
