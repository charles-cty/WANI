// SPDX-License-Identifier: Apache-2.0
#include "broker/objects.hpp"
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <vector>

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

int main()
try {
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
