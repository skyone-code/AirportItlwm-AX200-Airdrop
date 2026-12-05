// Per-antenna received energy for AWDL frames and for the station's AP. The
// firmware reports energy_a and energy_b separately; keeping both makes a weak
// management antenna visible instead of collapsing to the stronger chain.

#pragma once

#include <stddef.h>
#include <stdint.h>

namespace AWDL {

namespace chain_rssi_detail {

inline int32_t toDbm(uint8_t energy)
{
    return -int32_t(energy);
}

// Accumulator lives out here so the per-chain note body stays a thin dispatch.
inline void recordSample(int32_t level, uint32_t *count, int64_t *sum,
                         int32_t *lo, int32_t *hi)
{
    ++*count;
    *sum += level;
    if (*count == 1 || level < *lo)
        *lo = level;
    if (level > *hi)
        *hi = level;
}

inline int32_t meanOf(int64_t sum, uint32_t count)
{
    return count ? int32_t(sum / int64_t(count)) : 0;
}

}  // namespace chain_rssi_detail

struct ChainRssi {
    uint32_t frames = 0;
    uint32_t onlyA = 0, onlyB = 0;
    int64_t sumA = 0, sumB = 0;
    uint32_t nA = 0, nB = 0;
    uint32_t aAhead10 = 0, bAhead10 = 0;
    int32_t minA = 0, maxA = -256, minB = 0, maxB = -256;

    // Zero means the descriptor did not measure that chain.
    void note(uint8_t energyA, uint8_t energyB)
    {
        using namespace chain_rssi_detail;

        const bool hasA = energyA != 0;
        const bool hasB = energyB != 0;
        if (!hasA && !hasB)
            return;

        ++frames;
        const int32_t levelA = toDbm(energyA);
        const int32_t levelB = toDbm(energyB);

        if (hasA)
            recordSample(levelA, &nA, &sumA, &minA, &maxA);
        if (hasB)
            recordSample(levelB, &nB, &sumB, &minB, &maxB);

        if (hasA != hasB) {
            if (hasA)
                ++onlyA;
            else
                ++onlyB;
            return;
        }

        const int32_t gap = levelA - levelB;
        if (gap >= 10)
            ++aAhead10;
        else if (-gap >= 10)
            ++bAhead10;
    }

    int32_t meanA() const
    {
        return chain_rssi_detail::meanOf(sumA, nA);
    }

    int32_t meanB() const
    {
        return chain_rssi_detail::meanOf(sumB, nB);
    }
};

}  // namespace AWDL
