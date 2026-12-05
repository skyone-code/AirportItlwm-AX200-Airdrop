// Channel choices for a fixed AWDL schedule and the small wire encodings that
// accompany them. This file makes no regulatory decision and does not reserve
// the radio; the firmware's transmit path remains the final authority.

#pragma once

#include <stdint.h>

namespace AWDL {

namespace channel_rules {

constexpr unsigned kScheduleSlots = 16;

}  // namespace channel_rules

inline bool fixedScheduleChannel(uint8_t channel)
{
    // Stack-local band descriptor; alignment offset is 0 for the 2.4 GHz band.
    struct Band {
        uint8_t lo, hi, offset;
        bool needsAlign;
    };
    Band bands[3] = {
        {1, 13, 0, false},
        {36, 48, 0, true},
        {149, 165, 149, true}
    };

    for (const Band &band : bands) {
        if (channel < band.lo || channel > band.hi)
            continue;
        if (!band.needsAlign)
            return true;
        return (channel - band.offset) % 4 == 0;
    }
    return false;
}

// 20 MHz operating class from IEEE 802.11 Annex E table E-4. A captured
// peer uses 81 for channel 6 and 124 for channel 149.
inline uint8_t globalOperatingClass20(uint8_t channel)
{
    unsigned bucket;
    if (channel <= 13)
        bucket = 0;
    else if (channel <= 48)
        bucket = 1;
    else if (channel <= 161)
        bucket = 2;
    else
        bucket = 3;

    uint8_t klass;
    switch (bucket) {
    case 0: klass = 81; break;
    case 1: klass = 115; break;
    case 2: klass = 124; break;
    default: klass = 125; break;
    }
    return fixedScheduleChannel(channel) ? klass : 0;
}

// One flags byte for a legacy channel-sequence entry: the 2.4 GHz band bit is
// 0x2b, the 5 GHz bit is 0x1b, and an unavailable entry stays 00 00.
inline uint8_t legacySlotFlags(uint8_t channel)
{
    unsigned mode;
    if (channel == 0)
        mode = 0;
    else if (channel <= 14)
        mode = 1;
    else
        mode = 2;

    uint8_t flag;
    switch (mode) {
    case 0: flag = 0; break;
    case 1: flag = 0x2b; break;
    default: flag = 0x1b; break;
    }
    return flag;
}

// Entry zero is mandatory because the native update path rejects a schedule
// whose first entry is channel zero. Every other entry may be zero or name a
// channel this build can put in a fixed schedule.
inline bool encodableSchedule(const uint8_t *slots)
{
    if (slots == nullptr)
        return false;
    if (slots[0] == 0)
        return false;

    for (unsigned i = 0; i < channel_rules::kScheduleSlots; ++i) {
        const bool named = slots[i] != 0;
        if (named && !fixedScheduleChannel(slots[i]))
            return false;
    }
    return true;
}

}  // namespace AWDL
