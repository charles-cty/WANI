// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "host/result.hpp"
#include "host/object.hpp"
#include "common/guest_abi.h"
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <deque>
#include <condition_variable>

namespace wani {
class ObjectSession;
class ObjectGroup {
    friend class ObjectSession;
    enum class Kind { mutant, event, semaphore, port, packet, timer, section };
    struct Queue {
        std::deque<wani_completion> items;
        unsigned reserved = 0, io_reserved = 0;
    };
    struct Object {
        Kind kind = Kind::mutant;
        std::unique_ptr<Queue> queue;
        std::shared_ptr<host::Object> section;
        std::uint32_t section_bytes = 0;
        bool writable = false;
        std::shared_ptr<Object> target;
        std::weak_ptr<Object> port;
        wani_completion completion{};
        host::Object native;
        std::uint32_t creator = 0;
        std::uint32_t id;
        std::u16string name;
    };
    struct Port;
    struct Message {
        wani_alpc_message header;
        std::vector<unsigned char> data;
        std::weak_ptr<Port> client;
        bool delivered = false;
    };
    struct Port {
        std::u16string name;
        std::weak_ptr<Port> peer;
        std::deque<Message> messages;
        std::vector<std::uint32_t> replies;
        std::uint32_t maximum = WANI_ALPC_MAX_DATA;
        bool connecting = false, rejected = false, closed = false;
    };
    std::vector<std::weak_ptr<Port>> listeners_;
    std::uint32_t next_message_ = 1;
    struct PipeMessage { std::deque<unsigned char> data; bool complete = false; };
    struct PipeQueue {
        std::deque<PipeMessage> messages;
        std::uint32_t capacity = 0, bytes = 0, writer_process = 0, writer_thread = 0, writer_object = 0;
        std::uint64_t writer_cursor = 0;
    };
    struct PipeEndpoint;
    struct Pipe {
        std::u16string name;
        PipeQueue inbound, outbound;
        std::weak_ptr<PipeEndpoint> server, client;
        std::uint32_t sharing, maximum, generation = 0, timeout_ms = 50;
        bool message, listening = true, client_closed = false;
    };
    struct PipeEndpoint {
        std::shared_ptr<Pipe> pipe;
        std::uint32_t id, generation, access, process, grants = 1;
        bool server, message_mode, nonblocking;
    };
    std::mutex mutex_;
    std::condition_variable published_;
    std::uint64_t next_luid_ = UINT64_C(0x100000000);
    std::uint32_t next_id_ = 1;
    std::vector<std::shared_ptr<Object>> objects_;
    std::vector<std::weak_ptr<Pipe>> pipes_;
};

class ObjectSession {
public:
    ObjectSession(std::shared_ptr<ObjectGroup> group, std::uint32_t process, std::uint32_t limit)
        : group_(std::move(group)), process_(process), limit_(limit) {}
    ~ObjectSession();
    FileResult request(const void* data, std::uint32_t bytes, wani_object_state& output, wani_completion* completion = nullptr);
    const host::Object* wait_object(std::uint32_t id, std::uint32_t& kind) const;
    bool first_reference(std::uint32_t id) const { return grants_.at(id).references == 1; }
    FileResult named_section(const void* data, std::uint32_t bytes, std::uint32_t budget,
        wani_object_state& output, std::shared_ptr<host::Object>& backing);
    FileResult inherit_from(const ObjectSession& parent, const std::vector<std::uint32_t>& ids);
    FileResult inherit_pipes_from(const ObjectSession& parent, const std::vector<std::uint32_t>& ids);
    FileResult pipe_request(const void* data, std::uint32_t bytes, void* output, std::uint32_t capacity,
        wani_pipe_result& result);
    std::size_t size() const { return grants_.size() + pipe_grants_.size() + ports_.size(); }
    void bind_worker(std::uint32_t id) { worker_id_ = id; }
    void handle_limit(std::uint32_t limit) { limit_ = limit; }
private:
    FileResult port_request(const void*, std::uint32_t, void*, std::uint32_t, wani_pipe_result&);
    std::unordered_map<std::uint32_t, std::shared_ptr<ObjectGroup::Port>> ports_;
    struct Grant {
        std::shared_ptr<ObjectGroup::Object> object;
        unsigned references;
        bool inherited = false;
    };

    void collect();
    void dispatch(ObjectGroup::Object& port);
    FileResult completion_request(wani_object_request request, const unsigned char* payload,
        wani_object_state& output, wani_completion* completion);
    void finish_pipe_writes(std::uint32_t thread = 0, std::uint32_t object = 0);
    std::shared_ptr<ObjectGroup> group_;
    std::uint32_t process_, limit_, worker_id_ = 0;
    std::unordered_map<std::uint32_t, Grant> grants_;
    struct PipeGrant { std::shared_ptr<ObjectGroup::PipeEndpoint> endpoint; bool open = true; };
    std::unordered_map<std::uint32_t, PipeGrant> pipe_grants_;
};
}
