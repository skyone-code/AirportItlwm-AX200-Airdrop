#pragma once
#include "AWDL/AWDLBlockAck.hpp"

namespace AWDL {

// A single bounded handoff candidate kept in receive context. No allocation or
// firmware work is performed here.
struct PeerHandoff {
    static constexpr uint64_t requestLifetimeUS = 2000000;
    static constexpr uint64_t minimumIdleUS = 3000000;

    AddbaRequest request{};
    bool valid = false;
    uint64_t seenUS = 0;
    int generation = -1;
    uint32_t listener = 0;
    uint32_t epoch = 0;

    void clear() { valid = false; }

    bool current(uint64_t now, int gen, uint32_t token, uint32_t owner) const
    {
        if (!valid || now < seenUS)
            return false;
        if (now - seenUS > requestLifetimeUS)
            return false;
        return generation == gen && listener == token && epoch == owner;
    }

    bool note(const AddbaRequest &incoming, uint64_t now, int gen, uint32_t token,
              uint32_t owner)
    {
        if (!incoming.immediate || incoming.tid >= 8)
            return false;

        const bool sameOwner = current(now, gen, token, owner);
        if (sameOwner && memcmp(request.peer, incoming.peer, 6) != 0)
            return false;

        request = incoming;
        seenUS = now;
        generation = gen;
        listener = token;
        epoch = owner;
        valid = true;
        return true;
    }

    bool canRetire(uint64_t now, uint64_t lastData, bool queued, bool controlBusy) const
    {
        if (!lastData || now < lastData)
            return false;
        return (now - lastData) >= minimumIdleUS && !queued && !controlBusy;
    }
};

}  // namespace AWDL
