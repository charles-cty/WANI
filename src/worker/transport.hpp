// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "host/worker.hpp"
#include "common/protocol.hpp"

namespace wani::worker {
struct Channel {
    wani::host::Channel connection;
    std::uint32_t sequence = 0;
    unsigned char payload[WANI_MAX_TRANSFER_BYTES];
};
extern Channel channel;
extern unsigned char diagnostic[1024];
bool exchange(Request request, Response& response);
std::uint32_t finish(std::uint32_t status, std::uint32_t code);

class BrokerCall {
public:
    BrokerCall();
    ~BrokerCall();
    BrokerCall(const BrokerCall&) = delete;
    BrokerCall& operator=(const BrokerCall&) = delete;
};
}
