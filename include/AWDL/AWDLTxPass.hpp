// While the listener sits on a second channel, only peers that are currently
// there may transmit unicast data. The pump fills this pass list; the transmit
// pop reads it. Inactive means the list imposes no restriction.

#pragma once

#include <stdint.h>
#include <string.h>

namespace AWDL {

static constexpr unsigned kTxPassMax = 12;

struct TxPassList {
    bool active = false;
    unsigned count = 0;
    uint8_t addr[kTxPassMax][6] = {};

    void clear()
    {
        active = false;
        count = 0;
    }

    bool add(const uint8_t *address)
    {
        if (address == nullptr)
            return false;
        if (indexOf(address) < count)
            return true;
        if (count == kTxPassMax)
            return false;

        memcpy(addr[count], address, 6);
        ++count;
        return true;
    }

    bool contains(const uint8_t *address) const
    {
        return indexOf(address) < count;
    }

    bool holds(const uint8_t *address) const
    {
        const bool listed = contains(address);
        return active && !listed;
    }

private:
    unsigned indexOf(const uint8_t *address) const
    {
        for (unsigned i = 0; i < count; ++i) {
            const bool same = memcmp(addr[i], address, 6) == 0;
            if (same)
                return i;
        }
        return count;
    }
};

}  // namespace AWDL
