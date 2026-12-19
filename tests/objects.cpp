// SPDX-License-Identifier: Apache-2.0
#include "broker/objects.hpp"
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <vector>
#include <array>
#include <random>
#include <thread>
#include <windows.h>

static void require(bool value, const char* text)
{
    if (!value) throw std::runtime_error(text);
}

static wani::FileResult request(wani::ObjectSession& session, std::uint32_t operation, std::uint32_t id,
    std::uint32_t thread, std::uint32_t flags, const std::u16string& name, wani_object_state& state)
{
    wani_object_request header{operation, id, thread, flags, static_cast<std::uint32_t>(name.size() * 2)};
    std::vector<unsigned char> bytes(sizeof(header) + header.name_bytes);
    std::memcpy(bytes.data(), &header, sizeof(header));
    if (!name.empty()) std::memcpy(bytes.data() + sizeof(header), name.data(), header.name_bytes);
    return session.request(bytes.data(), static_cast<std::uint32_t>(bytes.size()), state);
}

static void event_checks()
{
    auto group = std::make_shared<wani::ObjectGroup>();
    wani::ObjectSession owner(group, 1, 8), child(group, 2, 8);
    wani::ObjectSession isolated(std::make_shared<wani::ObjectGroup>(), 3, 8);
    wani_object_state state;
    require(!request(owner, WANI_EVENT_CREATE, 0, 1, 0, u"automatic", state).status, "Cannot create automatic event");
    const auto automatic = state.object;
    require(!request(owner, WANI_EVENT_CREATE, 0, 1, 8, u"manual", state).status, "Cannot create manual event");
    const auto manual = state.object;
    require(!child.inherit_from(owner, {automatic, manual}).status, "Cannot inherit events");
    require(request(isolated, WANI_EVENT_OPEN, 0, 1, 0, u"automatic", state).status == 0xc0000034u,
        "Event name escaped its family");
    require(request(child, WANI_MUTANT_CREATE, 0, 1, 2, u"automatic", state).status == 0xc0000024u,
        "Mutant and event name collision was accepted");
    require(!request(child, WANI_EVENT_CREATE, 0, 1, 14, u"automatic", state).status && state.flags,
        "Existing event was not reported");
    require(!request(owner, WANI_EVENT_QUERY, automatic, 1, 0, {}, state).status && !state.count && !state.flags,
        "Opening an event changed its type or state");
    struct { wani_object_request header; std::uint32_t target; } pair{
        {WANI_SIGNAL_WAIT, automatic, 1, 0, 4}, UINT32_MAX};
    require(owner.request(&pair, sizeof(pair), state).status == WANI_STATUS_INVALID_HANDLE,
        "Signal-and-wait accepted a stale target");
    require(!request(child, WANI_EVENT_QUERY, automatic, 1, 0, {}, state).status && !state.count,
        "Failed signal-and-wait set the event");
    pair.target = automatic;
    require(!owner.request(&pair, sizeof(pair), state).status &&
        !request(child, WANI_EVENT_QUERY, automatic, 1, 0, {}, state).status && !state.count,
        "Signal-and-wait did not consume the auto-reset signal");
    struct WaitRequest { wani_object_request header; std::array<std::uint32_t, 2> ids; } wait = {
        {WANI_OBJECT_WAIT, 0, 1, 0, 8}, {automatic, manual}};
    std::mt19937 random(0x195e7);
    bool signaled[2] = {false, false};
    for (unsigned iteration = 0; iteration < 2000; ++iteration) {
        const auto operation = random() % 4, selected = random() % 2;
        const auto id = wait.ids[selected];
        if (operation < 2) {
            require(!request(child, operation ? WANI_EVENT_SET : WANI_EVENT_RESET, id, 1, 0, {}, state).status &&
                state.count == static_cast<unsigned>(signaled[selected]), "Event transition returned the wrong previous state");
            signaled[selected] = operation != 0;
        } else {
            const bool all = operation == 3;
            wait.header.flags = all;
            const bool ready = all ? signaled[0] && signaled[1] : signaled[0] || signaled[1];
            const unsigned index = all || signaled[0] ? 0 : 1;
            const auto status = owner.request(&wait, sizeof(wait), state).status;
            require(status == (ready ? 0u : 0x102u), "Event wait differs from the state model");
            if (ready) {
                require(state.count == index && !state.flags, "Event wait returned the wrong index");
                if (all || !index) signaled[0] = false;
            }
        }
        for (unsigned i = 0; i < 2; ++i)
            require(!request(owner, WANI_EVENT_QUERY, wait.ids[i], 1, 0, {}, state).status && state.count == static_cast<unsigned>(signaled[i]),
                "Event wait consumed an unrelated signal");
    }
    wait.ids[1] = automatic;
    require(owner.request(&wait, sizeof(wait), state).status == WANI_STATUS_INVALID_PARAMETER,
        "Duplicate wait object was accepted");
}

static void semaphore_checks()
{
    auto group = std::make_shared<wani::ObjectGroup>();
    wani::ObjectSession parent(group, 1, 4), child(group, 2, 4);
    wani_object_state state{};
    struct { wani_object_request header; wani_semaphore_counts counts; } create{
        {WANI_SEMAPHORE_CREATE, 0, 1, 0, 8}, {2, 1}};
    require(parent.request(&create, sizeof(create), state).status == WANI_STATUS_INVALID_PARAMETER,
        "Invalid initial count accepted");
    create.counts = {0, 1};
    require(!parent.request(&create, sizeof(create), state).status, "Cannot create semaphore");
    const auto id = state.object;
    require(!child.inherit_from(parent, {id}).status, "Cannot inherit semaphore");
    require(!request(child, WANI_SEMAPHORE_RELEASE, id, 1, 1, {}, state).status && !state.count,
        "Cannot release inherited semaphore");
    require(!request(parent, WANI_SEMAPHORE_QUERY, id, 1, 0, {}, state).status && state.count == 1,
        "Parent missed semaphore release");
    require(request(parent, WANI_EVENT_SET, id, 1, 0, {}, state).status == 0xc0000024u,
        "Event operation accepted a semaphore");
}

static void port_checks()
{
    auto group = std::make_shared<wani::ObjectGroup>();
    wani::ObjectSession owner(group, 1, 2), client(group, 2, 1);
    wani::ObjectSession other(std::make_shared<wani::ObjectGroup>(), 3, 1);
    wani_pipe_result state{};
    wani_alpc_message message{};
    auto call = [&](wani::ObjectSession& session, unsigned op, unsigned port = 0, unsigned id = 0, unsigned type = 0) {
        struct { wani_alpc_request header; char16_t name[2]; } data{};
        data.header = {op, port, 7, type, port ? 0u : 4u, id};
        data.name[0] = u'\\';
        data.name[1] = u'p';
        return session.pipe_request(&data, static_cast<unsigned>(sizeof(data.header)) + data.header.name_bytes,
            &message, sizeof(message), state).status;
    };
    require(!call(owner, WANI_ALPC_CREATE), "Cannot create port");
    auto listener = state.object;
    require(call(other, WANI_ALPC_CONNECT) == 0xc0000034u, "Port name escaped its family");
    require(!call(client, WANI_ALPC_CONNECT), "Cannot connect from child session");
    auto child = state.object;
    require(call(client, WANI_ALPC_RECEIVE, listener) == WANI_STATUS_INVALID_HANDLE, "Client used server grant");
    require(!call(owner, WANI_ALPC_RECEIVE, listener) && message.process == 2 && message.thread == 7,
        "Wrong connection sender");
    require(!call(owner, WANI_ALPC_ACCEPT, listener, message.id), "Cannot accept connection");
    auto server = state.object;
    require(!call(client, WANI_ALPC_RECEIVE, child) && message.process == 1, "Missing connection reply");
    require(!call(client, WANI_ALPC_SEND, child, 0, WANI_ALPC_REQUEST), "Cannot send request");
    auto request_id = state.flags;
    require(!call(owner, WANI_ALPC_RECEIVE, server) && message.id == request_id, "Missing request");
    require(call(owner, WANI_ALPC_SEND, server, request_id + 1, WANI_ALPC_REPLY) == 0xc000021fu,
        "Port accepted a reply with an unknown ID");
    require(!call(owner, WANI_ALPC_SEND, server, request_id, WANI_ALPC_REPLY), "Cannot reply");
    require(call(owner, WANI_ALPC_SEND, server, request_id, WANI_ALPC_REPLY) == 0xc000021fu,
        "Port accepted a duplicate reply");
    require(!call(client, WANI_ALPC_RECEIVE, child, request_id), "Cannot receive matching reply");
    for (unsigned i = 0; i < 32; ++i)
        require(!call(client, WANI_ALPC_SEND, child, 0, WANI_ALPC_DATAGRAM), "Premature port queue overflow");
    require(call(client, WANI_ALPC_SEND, child, 0, WANI_ALPC_DATAGRAM) == WANI_STATUS_QUOTA_EXCEEDED,
        "Port exceeded its message quota");
    require(!call(owner, WANI_ALPC_RECEIVE, server) && !call(client, WANI_ALPC_SEND, child, 0, WANI_ALPC_DATAGRAM),
        "Port did not reuse a message slot");
    require(!call(owner, WANI_ALPC_CLOSE, server), "Cannot close server");
    require(call(client, WANI_ALPC_RECEIVE, child) == 0xc0000037u, "Missing disconnect");
    require(!call(client, WANI_ALPC_CLOSE, child) && !call(client, WANI_ALPC_CONNECT), "Cannot reconnect");
    child = state.object;
    require(!call(owner, WANI_ALPC_RECEIVE, listener) && !call(owner, WANI_ALPC_REJECT, listener, message.id),
        "Cannot reject connection");
    require(call(client, WANI_ALPC_RECEIVE, child) == 0xc0000041u, "Missing connection refusal");
}

static void completion_checks()
{
    auto group = std::make_shared<wani::ObjectGroup>();
    wani::ObjectSession owner(group, 1, 3), child(group, 2, 3);
    wani_object_state state{};
    require(!request(owner, WANI_PORT_CREATE, 0, 1, 0, {}, state).status, "Cannot create port");
    const auto port = state.object;
    require(!request(owner, WANI_PACKET_CREATE, 0, 1, 0, {}, state).status, "Cannot create packet");
    const auto packet = state.object;
    require(!request(owner, WANI_EVENT_CREATE, 0, 1, 0, {}, state).status, "Cannot create wait target");
    const auto event = state.object;
    require(child.inherit_from(owner, {event, port}).status && !child.size(), "Inherited a private port");
    require(!child.inherit_from(owner, {event}).status, "Cannot inherit wait target");

    // The completion follows a 20-byte header without alignment padding.
    auto post = [&](unsigned id, unsigned target, unsigned flags = 0) {
        wani_object_request header{target ? WANI_PACKET_ASSOCIATE : WANI_PORT_POST,
            target ? packet : port, 1, target ? port : flags, sizeof(wani_completion)};
        wani_completion entry{id, 0, 0, 0, target};
        unsigned char wire[sizeof(header) + sizeof(entry)];
        std::memcpy(wire, &header, sizeof(header));
        std::memcpy(wire + sizeof(header), &entry, sizeof(entry));
        return owner.request(wire, sizeof(wire), state).status;
    };
    require(!post(255, event) && !state.flags, "Cannot reserve queue space");
    require(post(0, 0, WANI_POST_COMMIT), "I/O consumed a wait reservation");
    require(!request(owner, WANI_PORT_POST, port, 1, WANI_POST_RESERVE, {}, state).status, "Cannot reserve I/O");
    for (unsigned i = 0; i < 254; ++i) require(!post(i, 0), "Premature queue overflow");
    require(post(254, 0) == WANI_STATUS_QUOTA_EXCEEDED, "Post took I/O capacity");
    require(!post(254, 0, WANI_POST_COMMIT), "Cannot commit reserved I/O");
    require(post(256, 0) == WANI_STATUS_QUOTA_EXCEEDED, "Post took reserved queue space");
    require(!request(child, WANI_EVENT_SET, event, 1, 0, {}, state).status, "Cannot signal wait target");
    require(!request(owner, WANI_EVENT_QUERY, event, 1, 0, {}, state).status && !state.count,
        "Wait packet did not consume the event");
    require(!request(owner, WANI_PORT_QUERY, port, 1, 0, {}, state).status && state.count == 256,
        "Missing queued packet");

    std::array<std::array<unsigned, 256>, 2> seen{};
    auto consume = [&](unsigned index) {
        wani_object_request remove{WANI_PORT_REMOVE, port, index + 1, 0, 0};
        wani_object_state ignored{};
        wani_completion item{};
        while (!owner.request(&remove, sizeof(remove), ignored, &item).status) {
            if (item.key >= 256) return;
            ++seen[index][item.key];
        }
    };
    std::thread other(consume, 1);
    consume(0);
    other.join();
    for (unsigned i = 0; i < 256; ++i) require(seen[0][i] + seen[1][i] == 1, "Lost or repeated completion");
    require(!post(0, event), "Cannot reuse dequeued packet");
    require(!request(owner, WANI_MUTANT_CLOSE, packet, 1, 0, {}, state).status, "Cannot close pending packet");
    for (unsigned i = 0; i < 256; ++i) require(!post(i, 0), "Packet close leaked queue capacity");
}

static void section_checks()
{
    auto group = std::make_shared<wani::ObjectGroup>();
    wani::ObjectSession parent(group, 1, 4), child(group, 2, 4);
    wani::ObjectSession isolated(std::make_shared<wani::ObjectGroup>(), 3, 4);
    struct { wani_object_request header; wani_named_section options; char16_t name[2]; } data{
        {WANI_SECTION_NAMED, 0, 1, WANI_SECTION_NEW, sizeof(wani_named_section) + 4},
        {17, SECTION_MAP_READ}, {u'a', u'b'}};
    wani_object_state state{};
    std::shared_ptr<wani::host::Object> first, reopened;
    require(parent.named_section(&data, sizeof(data), 4095, state, first).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Section exceeded the page budget");
    require(!parent.named_section(&data, sizeof(data), 4096, state, first).status && first,
        "Cannot create read-only section");
    data.header.flags = 0;
    data.options = {0, SECTION_MAP_WRITE};
    require(child.named_section(&data, sizeof(data), 4096, state, reopened).status == WANI_STATUS_ACCESS_DENIED,
        "Section reopen added write access");
    data.options.access = SECTION_MAP_READ;
    require(!child.named_section(&data, sizeof(data), 4096, state, reopened).status && first == reopened,
        "Family section lost its backing");
    require(isolated.named_section(&data, sizeof(data), 4096, state, reopened).status == 0xc0000034u,
        "Section name escaped the family");
}

static void pipe_checks()
{
    auto group = std::make_shared<wani::ObjectGroup>();
    wani::ObjectSession owner(group, 1, 8), reader(group, 2, 8), heir(group, 3, 1);
    wani::ObjectSession isolated(std::make_shared<wani::ObjectGroup>(), 4, 8);
    wani_pipe_result state;
    std::array<unsigned char, 64> output{};
    const auto call = [&](wani::ObjectSession& session, wani_pipe_request header, const void* data = nullptr,
        unsigned bytes = 0) {
        std::vector<unsigned char> wire(sizeof(header) + bytes);
        std::memcpy(wire.data(), &header, sizeof(header));
        if (bytes) std::memcpy(wire.data() + sizeof(header), data, bytes);
        return session.pipe_request(wire.data(), static_cast<unsigned>(wire.size()), output.data(), static_cast<unsigned>(output.size()), state).status;
    };
    const std::u16string name = u"family-pipe";
    wani_pipe_request create{WANI_PIPE_CREATE, 0, 1, WANI_PIPE_MESSAGE | WANI_PIPE_READ_MESSAGE,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 7, 11, 0, 0};
    require(!call(owner, create, name.data(), static_cast<unsigned>(name.size() * 2)), "Cannot create pipe");
    const auto server = state.object;
    const wani_pipe_request wait{WANI_PIPE_WAIT, 0, 1};
    const auto name_bytes = static_cast<unsigned>(name.size() * 2);
    require(call(isolated, wait, name.data(), name_bytes) == 0xc0000034u, "Pipe wait crossed families");
    require(!call(reader, wait, name.data(), name_bytes) && !reader.size(), "Waiting claimed a pipe grant");
    wani_pipe_request open{WANI_PIPE_OPEN, 0, 1, 0, FILE_GENERIC_READ | FILE_GENERIC_WRITE};
    require(call(isolated, open, name.data(), static_cast<unsigned>(name.size() * 2)) == 0xc0000034u,
        "Pipe name escaped its family");
    require(!call(reader, open, name.data(), static_cast<unsigned>(name.size() * 2)), "Cannot connect family pipe");
    const auto client = state.object;
    require(call(reader, wait, name.data(), name_bytes) == 0x103u && state.flags, "Busy pipe lost its timeout");
    require(!call(reader, {WANI_PIPE_PEERS, client, 1}) && state.object == 1 && state.flags == 2,
        "Pipe endpoint process IDs differ");
    require(!heir.inherit_pipes_from(owner, {server, server}).status && heir.size() == 1,
        "Duplicate inherited pipe IDs consumed extra quota");
    wani_pipe_request write{WANI_PIPE_WRITE, server, 1, 0, 0, 0, 0, 0, 0, 13, 0};
    const unsigned char data[] = {0x79, 0x25, 0x01, 0xfe, 0x30, 0x11, 0x48, 0x82, 0x90, 0x2a, 0xb3, 0x18, 0xd4};
    require(call(owner, write, data, sizeof(data)) == 0x103u && state.bytes == 11, "Pipe did not apply buffer pressure");
    write.cursor = 1;
    write.length = 2;
    require(call(owner, write, data + 11, 2) == WANI_STATUS_INVALID_PARAMETER, "Pipe accepted a repeated write cursor");
    wani_pipe_request read{WANI_PIPE_READ, client, 1, 0, 0, 0, 0, 0, 0, 5, 0};
    require(!call(reader, read) && state.bytes == 5 && !std::memcmp(output.data(), data, 5), "Byte pipe read differs");
    write.cursor = 11;
    require(!call(owner, write, data + 11, 2) && state.bytes == 2, "Cannot complete partial pipe write");
    read.length = 13;
    require(!call(reader, read) && state.bytes == 8 && !std::memcmp(output.data(), data + 5, 8), "Pipe tail differs");
    write.cursor = 0; write.length = 13;
    require(call(owner, write, data, sizeof(data)) == 0x103u, "Cannot start cancelled writer");
    require(!call(owner, {WANI_PIPE_CLOSE, server, 1}), "Cannot close writer grant");
    require(!call(heir, {WANI_PIPE_PEERS, server, 1}) && state.object == 1 && state.flags == 2,
        "Inheritance changed the original pipe server ID");
    read.length = 13;
    require(!call(reader, read) && state.bytes == 11, "Closing a writer lost its partial data");
    write.length = 2;
    require(!call(heir, write, data, 2), "Closing a grant left its inherited endpoint locked");
    require(!call(reader, read) && state.bytes == 2, "Inherited writer data differs");
    require(!call(heir, {WANI_PIPE_CLOSE, server, 1}), "Cannot close final writer");
    require(call(reader, read) == 0xc000014bu, "Final pipe close did not break the connection");
}

int main()
try {
    event_checks();
    semaphore_checks();
    completion_checks();
    port_checks();
    section_checks();
    pipe_checks();
    auto group = std::make_shared<wani::ObjectGroup>();
    auto parent = std::make_unique<wani::ObjectSession>(group, 13, 1);
    wani::ObjectSession child(group, 37, 2), isolated(std::make_shared<wani::ObjectGroup>(), 81, 2);
    wani_object_state state{};
    require(!request(*parent, WANI_MUTANT_CREATE, 0, 1, 6, u"Shared", state).status, "Cannot create owned named mutant");
    const auto id = state.object;
    require(!request(child, WANI_MUTANT_OPEN, 0, 1, 1, u"SHARED", state).status && state.object == id,
        "Family session cannot open the named object");
    require(request(isolated, WANI_MUTANT_OPEN, 0, 1, 1, u"Shared", state).status == 0xc0000034u,
        "Name escaped its process family");
    require(request(child, WANI_MUTANT_ACQUIRE, id, 1, 0, {}, state).status == 0x102,
        "Equal thread IDs in different sessions shared ownership");
    require(request(child, WANI_MUTANT_RELEASE, id, 1, 0, {}, state).status == 0xc0000046u,
        "Other process released the owned mutant");
    require(request(*parent, WANI_MUTANT_CREATE, 0, 1, 0, u"Second", state).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Mutant quota was bypassed");
    require(!request(*parent, WANI_MUTANT_CLOSE, id, 1, 0, {}, state).status, "Cannot close the owned handle");
    require(request(*parent, WANI_MUTANT_CREATE, 0, 1, 0, u"ClosedOwner", state).status == WANI_STATUS_QUOTA_EXCEEDED,
        "Closing an owned handle bypassed the live object quota");
    require(request(child, WANI_MUTANT_ACQUIRE, id, 1, 0, {}, state).status == 0x102,
        "Closing a handle released ownership before thread exit");
    parent.reset();
    require(!request(child, WANI_MUTANT_ACQUIRE, id, 1, 0, {}, state).status && state.flags == 1,
        "Process exit did not abandon ownership");
    require(!request(child, WANI_MUTANT_ACQUIRE, id, 1, 0, {}, state).status && !state.flags,
        "Recursive acquire repeated abandonment");
    require(!request(child, WANI_MUTANT_QUERY, id, 1, 0, {}, state).status &&
        state.count == UINT32_MAX && state.flags == 1, "Recursive count differs");
    require(!request(child, WANI_MUTANT_ABANDON, 0, 1, 0, {}, state).status,
        "Thread abandonment failed");
    require(!request(child, WANI_MUTANT_ACQUIRE, id, 9, 0, {}, state).status && state.flags,
        "New thread did not receive abandonment");
    require(!request(child, WANI_MUTANT_RELEASE, id, 9, 0, {}, state).status && state.count == 0,
        "Release returned the wrong previous count");
    require(!request(child, WANI_MUTANT_CLOSE, id, 9, 0, {}, state).status, "Cannot close final grant");
    require(request(child, WANI_MUTANT_OPEN, 0, 1, 0, u"Shared", state).status == 0xc0000034u,
        "Final unowned close retained the named object");
    const wani_object_request truncated{WANI_MUTANT_CREATE, 0, 1, 0, 2};
    require(child.request(&truncated, sizeof(truncated), state).status == WANI_STATUS_INVALID_PARAMETER,
        "Truncated object name was accepted");
    require(!request(child, WANI_MUTANT_CREATE, 0, 1, 0, u"Shared", state).status && state.object != id,
        "Object identity was reused");
    std::cout << "Process-family object checks passed\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
