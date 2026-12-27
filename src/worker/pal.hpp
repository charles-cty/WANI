// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "common/protocol.hpp"

namespace wani::host { class GuestVm; }
namespace wani::worker {
struct Session {
    Startup startup;
    char argument_data[WANI_MAX_ARGUMENT_BYTES];
    char environment_data[WANI_MAX_ENVIRONMENT_BYTES];
    char namespace_data[WANI_MAX_TRANSFER_BYTES];
    char inherited_data[WANI_MAX_TRANSFER_BYTES];
};
extern Session session;

// The selected execution target supplies these hooks.
bool initialize_engine();
bool valid_program(const Startup& startup);
std::uint32_t run_program(const Startup& startup, const unsigned char* bytes, std::uint32_t& application_exit);

namespace pal {
using Handler = const char*(host::GuestVm&, const std::uint64_t*, std::uint32_t&);
#define WANI_PAL(name, signature, implementation) Handler name;
#include "services.inc"
#undef WANI_PAL
}
}
