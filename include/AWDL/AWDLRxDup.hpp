// One duplicate-detection record per AWDL transmitter. A shared record mixes
// sequence numbers from different peers; this table keeps them separate and
// evicts the least recently used owner only when every slot is occupied.

#pragma once

#include <stdint.h>
#include <string.h>

namespace AWDL {

template <typename State, unsigned N>
struct TransmitterStates {
    struct Entry {
        uint8_t addr[6];
        bool used;
        uint32_t lastUse;
        State state;
    };

    Entry entries[N] = {};
    uint32_t clock = 0;
    uint32_t replaced = 0;

    State *stateFor(const uint8_t *addr)
    {
        Entry *match = findMatch(addr);
        if (match != nullptr) {
            match->lastUse = ++clock;
            return &match->state;
        }

        Entry *target = findVacant();
        if (target == nullptr)
            target = findOldest();

        if (target->used)
            ++replaced;
        resetEntry(target, addr);
        return &target->state;
    }

    void clear()
    {
        memset(entries, 0, sizeof(entries));
        clock = 0;
    }

private:
    Entry *findMatch(const uint8_t *addr)
    {
        for (unsigned i = 0; i < N; ++i) {
            Entry &entry = entries[i];
            if (entry.used && memcmp(entry.addr, addr, 6) == 0)
                return &entry;
        }
        return nullptr;
    }

    Entry *findVacant()
    {
        for (unsigned i = 0; i < N; ++i) {
            if (!entries[i].used)
                return &entries[i];
        }
        return nullptr;
    }

    Entry *findOldest()
    {
        unsigned oldest = 0;
        for (unsigned i = 1; i < N; ++i) {
            if (entries[i].lastUse < entries[oldest].lastUse)
                oldest = i;
        }
        return &entries[oldest];
    }

    void resetEntry(Entry *entry, const uint8_t *addr)
    {
        memset(entry, 0, sizeof(*entry));
        memcpy(entry->addr, addr, 6);
        entry->used = true;
        entry->lastUse = ++clock;
    }
};

}  // namespace AWDL
