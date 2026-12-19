// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "channel.hpp"
#include "common/guest_abi.h"

namespace wani::host {
std::uint32_t async_notify(std::uint64_t event, std::uint32_t action);
bool initialize_worker(Channel& channel);
bool worker_modules_valid();
std::uint32_t initialize_console_events(const std::uint64_t (&events)[2]);
std::uint32_t wait_console_event(std::uint32_t& event);
std::uint32_t stop_console_events();
std::uint32_t current_process_id(std::uint32_t& id);
std::uint32_t current_process_times(wani_process_times& times);
std::uint32_t current_process_cycles(wani_process_cycles& cycles);
std::uint32_t yield_thread();
std::uint32_t read_clock(std::uint32_t clock, wani_clock_reading& result);
std::uint32_t wait_clock(std::uint32_t mode, std::uint64_t ticks);
std::uint32_t read_clock_adjustment(std::uint32_t precision, wani_clock_adjustment& result);
std::uint32_t read_system_time_zone(bool dynamic, wani_time_zone& result);
std::uint32_t convert_clock(std::uint32_t direction, std::int64_t ticks, std::int64_t& result);
std::uint32_t convert_utf8(std::uint32_t direction, const void* source, std::uint32_t source_bytes,
    void* destination, std::uint32_t capacity, std::uint32_t& result_bytes);
std::int32_t compare_text(bool ignore_case, const void* left, std::uint32_t left_units,
    const void* right, std::uint32_t right_units);
void destroy_worker();
[[noreturn]] void exit_worker(std::uint32_t status);
}
