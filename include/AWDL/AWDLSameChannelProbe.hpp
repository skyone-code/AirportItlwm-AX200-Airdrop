#pragma once
#include <stdint.h>

namespace AWDL {

// An explicit receive lease around the existing ADDBA probe. It never turns into
// a data-mode policy.
struct SameChannelProbe {
    static constexpr uint64_t maxWindowUS = 250000;

    bool enabled = false;
    bool applied = false;
    bool restorePending = false;
    uint32_t opens = 0;
    uint32_t closes = 0;
    uint32_t restoreFailures = 0;
    uint64_t sinceUS = 0;
    uint64_t lastUS = 0;
    uint64_t maxUS = 0;

    bool wants(unsigned own, unsigned station, bool receiveSession, bool asking,
               bool receiveFilterOff, uint64_t deadline, uint64_t now) const
    {
        if (!enabled || own == 0 || own != station)
            return false;
        if (!receiveSession || !asking || receiveFilterOff)
            return false;
        if (deadline <= now)
            return false;
        return (deadline - now) <= maxWindowUS;
    }

    void noteApplied(bool live, uint64_t now)
    {
        if (live == applied)
            return;

        if (live) {
            ++opens;
            sinceUS = now;
        } else {
            ++closes;
            lastUS = (now >= sinceUS) ? (now - sinceUS) : 0;
            if (lastUS > maxUS)
                maxUS = lastUS;
            sinceUS = 0;
        }
        applied = live;
    }
};

}  // namespace AWDL
