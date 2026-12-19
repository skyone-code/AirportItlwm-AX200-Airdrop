#pragma once
#include <stdint.h>
namespace AWDL {
// Continuity Camera and Sidecar run as a real-time group (RTG). With the peer on the Mac's Wi-Fi network, macOS's
// RealTimeGroup plan puts AWDL on the router's channel. A Broadcom Mac then runs AWDL on the router's channel and
// width (buildAWDLChanSequence keeps the router's chanspec). While such a plan holds, the listener (and the
// scheduler's handle) join the station's binding on its PHY context: one channel for both MACs, no time-sharing.
//
// macOS's AWDL entries are those outside 6, 7, 14 and 15 (its Wi-Fi slots). The listener shares when most of them
// (a majority of the 12) name the station's channel. No band, channel or width is assumed.

constexpr unsigned kRtgShareAwdlEntries = 12;
// The plan must hold this long before the listener moves over (macOS can flip Data / Infra Priority every 0.5 s),
// and be gone this long before it moves back. Transitions are at least kRtgShareGapUS apart, except a safety
// move back (the station's channel or width changed under the shared listener).
constexpr uint64_t kRtgShareEnterUS = 300000, kRtgShareLeaveUS = 3000000, kRtgShareGapUS = 2000000;

inline unsigned awdlEntriesNaming(const uint8_t (&plan)[16], unsigned channel)
{
    unsigned n = 0;
    for (unsigned i = 0; i < 16; ++i)
        n += (i & 7) < 6 && channel && plan[i] == channel;
    return n;
}

// Whether macOS's plan puts most of its AWDL entries on the station's channel (any band).
inline bool rtgSharePlan(const uint8_t (&plan)[16], unsigned station)
{
    return station && 2 * awdlEntriesNaming(plan, station) > kRtgShareAwdlEntries;
}

// Why the listener isn't shared (AWDL_CoexRtgShare "why").
enum : uint32_t {
    kRtgWhyOff = 0x1,        // -awdlnortgshare, or the listener isn't on its own context (-awdlcoexmulti)
    kRtgWhyPlan = 0x2,       // no plan, or not an RTG plan on the station's channel
    kRtgWhyStation = 0x4,    // not associated
    kRtgWhyWidth = 0x8,      // net80211 reports a station width this code doesn't know
    kRtgWhyUnusable = 0x10,  // the station's channel is DFS, no-IR or inactive (regulatory), or outside the schedule format
    kRtgWhyBusy = 0x20,      // a move, a second-channel visit or a session is in the way (tried again next tick)
};

// The held decision: a change of the condition counts only once it has lasted kRtgShareEnterUS (to share) or
// kRtgShareLeaveUS (to go back).
struct RtgShareHold {
    bool want = false;
    uint64_t sinceUS = 0;
    bool update(bool condition, uint64_t nowUS)
    {
        if (condition == want) {
            sinceUS = 0;
            return want;
        }
        if (!sinceUS)
            sinceUS = nowUS ? nowUS : 1;
        if (nowUS - sinceUS >= (condition ? kRtgShareEnterUS : kRtgShareLeaveUS)) {
            want = condition;
            sinceUS = 0;
        }
        return want;
    }
    void reset()
    {
        want = false;
        sinceUS = 0;
    }
};

inline bool rtgShareGapOk(uint64_t lastUS, uint64_t nowUS)
{
    return !lastUS || nowUS - lastUS >= kRtgShareGapUS;
}

// The width the shared listener uses inside the station's PHY, from the station's width: its primary 20 MHz for a
// station at 20 or 40 MHz, its primary 80 MHz for a station at 80, 80+80 or 160 MHz (the PHY receives both; AWDL
// itself goes up to 80). 0 for a width this code doesn't know. The caller drops 80 to 20 when the primary 80 MHz
// block can't be used for sending (rtgShare80BlockFirst). chw is net80211's IEEE80211_CHAN_WIDTH_* value:
// 0 20 MHz no HT, 1 20 MHz, 2 40, 3 80, 4 80+80, 5 160.
inline int rtgShareWidthMHz(unsigned chw)
{
    return chw <= 2 ? 20 : chw <= 5 ? 80 : 0;
}

// The first channel of the 5 GHz 80 MHz block channel ch is in (36, 52, 100, 116, 132, 149 or 165), 0 when ch is not
// a 5 GHz 20 MHz channel. The primary 80 MHz of an 80+80 or 160 MHz channel is always one of these blocks.
inline unsigned rtgShare80BlockFirst(unsigned ch)
{
    if (ch >= 36 && ch <= 144 && !(ch % 4) && !(ch > 64 && ch < 100))
        return 36 + (ch - 36) / 16 * 16;
    if (ch >= 149 && ch <= 177 && !((ch - 149) % 4))
        return 149 + (ch - 149) / 16 * 16;
    return 0;
}
}
