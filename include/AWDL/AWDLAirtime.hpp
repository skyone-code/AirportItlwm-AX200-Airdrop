#pragma once

// Diagnostic airtime accounting for sends to one AWDL peer. Each sample
// classifies the interval since the previous sample and credits it to one state;
// gaps beyond kGapCapUS are booked as unsampled instead.

#include <stdint.h>

namespace AWDL {

enum AirtimeState : uint8_t {
    kAirtimeNoAirtime,
    kAirtimePeerAway,
    kAirtimeNoDemand,
    kAirtimePolicyBlocked,
    kAirtimeEmptyWithReady,
    kAirtimeQueued,
    kAirtimeStates,
};

struct AirtimeSample {
    bool localWindow;
    bool peerAvailable;
    bool hostReady;
    bool policyAllows;
    bool firmwareQueued;
};

namespace airtime_detail {

enum ClassStage : uint8_t {
    stageNoWindow,
    stagePeerGone,
    stageIdle,
    stageBlocked,
    stageQueued,
    stageReady,
};

constexpr ClassStage classifyStage(AirtimeSample sample)
{
    const bool demandMissing = !sample.hostReady && !sample.firmwareQueued;
    const bool gateMissing = !sample.policyAllows && !sample.firmwareQueued;

    if (!sample.localWindow)
        return stageNoWindow;
    if (!sample.peerAvailable)
        return stagePeerGone;
    if (demandMissing)
        return stageIdle;
    if (gateMissing)
        return stageBlocked;
    if (sample.firmwareQueued)
        return stageQueued;
    return stageReady;
}

}  // namespace airtime_detail

constexpr AirtimeState airtimeClassify(AirtimeSample sample)
{
    switch (airtime_detail::classifyStage(sample)) {
    case airtime_detail::stageNoWindow:
        return kAirtimeNoAirtime;
    case airtime_detail::stagePeerGone:
        return kAirtimePeerAway;
    case airtime_detail::stageIdle:
        return kAirtimeNoDemand;
    case airtime_detail::stageBlocked:
        return kAirtimePolicyBlocked;
    case airtime_detail::stageQueued:
        return kAirtimeQueued;
    case airtime_detail::stageReady:
        return kAirtimeEmptyWithReady;
    }
    return kAirtimeNoAirtime;
}

struct AirtimeAccount {
    uint64_t us[kAirtimeStates] = {};
    uint64_t unsampledUS = 0;
    uint32_t samples = 0;
    uint32_t maxGapUS = 0;

    uint64_t totalUS() const
    {
        uint64_t total = 0;
        for (const uint64_t &credit : us)
            total += credit;
        return total;
    }

    uint32_t share(unsigned state) const
    {
        const uint64_t total = totalUS();
        const bool usable = state < kAirtimeStates && total != 0;
        if (!usable)
            return 0;
        return static_cast<uint32_t>((us[state] * 1000) / total);
    }
};

class AirtimeMeter {
public:
    static constexpr uint32_t kGapCapUS = 20000;

    AirtimeAccount all;
    AirtimeAccount bulk;

    bool sample(uint64_t nowUS, AirtimeSample state, bool inBulk)
    {
        if (started && nowUS < atUS)
            return false;

        const bool hadStarted = started;
        const uint64_t gap = hadStarted ? nowUS - atUS : 0;

        if (hadStarted) {
            creditInterval(all, gap);
            if (lastBulk)
                creditInterval(bulk, gap);
        }

        started = true;
        atUS = nowUS;
        lastState = airtimeClassify(state);
        lastBulk = inBulk;
        ++all.samples;
        if (inBulk)
            ++bulk.samples;
        return true;
    }

    void restart() { started = false; }

    void clear() { *this = AirtimeMeter{}; }

private:
    void creditInterval(AirtimeAccount &account, uint64_t gap)
    {
        const bool beyondCap = gap > kGapCapUS;
        if (beyondCap) {
            account.unsampledUS += gap;
            return;
        }
        account.us[lastState] += gap;
        const bool longer = gap > account.maxGapUS;
        if (longer)
            account.maxGapUS = static_cast<uint32_t>(gap);
    }

    uint64_t atUS = 0;
    AirtimeState lastState = kAirtimeNoAirtime;
    bool lastBulk = false;
    bool started = false;
};

}  // namespace AWDL
