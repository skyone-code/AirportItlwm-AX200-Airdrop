#pragma once
#include <stdint.h>

namespace AWDL {

// A peer-gated train is roughly 173 s at the nominal 110 TU cadence.
constexpr unsigned probeLimit(bool fast, bool peerGated = false)
{
    const unsigned ordinary = fast ? 64U : 8U;
    return peerGated ? 1536U : ordinary;
}

constexpr unsigned probeDelayUS(bool fast, unsigned submitted, bool pending,
                                bool attempted)
{
    const bool withinBudget = fast && submitted != 0U &&
                              submitted < probeLimit(fast);
    const bool unfinished = pending || !attempted;
    return (withinBudget && unfinished) ? 110U * 1024U : 6000000U;
}

constexpr bool peerRecentlyHeard(bool everHeard, uint64_t nowUS,
                                 uint64_t lastHeardUS)
{
    if (!everHeard)
        return false;
    if (nowUS < lastHeardUS)
        return false;
    return (nowUS - lastHeardUS) <= 8000000U;
}

enum class AckProbe : int {
    None = -1,
    PeerAWDL = 0,
    PeerHardware = 1,
    ControlAWDL = 2,
    ControlHardware = 3,
    PeerNeighbor = 4,
    PeerEcho = 5,
    PeerForeign = 6,
};

constexpr AckProbe ackProbeFor(unsigned frame, bool peerKnown, bool elicit = false,
                               bool foreign = false)
{
    if ((frame & 3U) != 1U)
        return AckProbe::None;

    switch (frame & 15U) {
    case 1U:
        if (!peerKnown)
            return AckProbe::None;
        return foreign ? AckProbe::PeerForeign : AckProbe::PeerAWDL;
    case 5U:
        if (!peerKnown)
            return AckProbe::None;
        return elicit ? AckProbe::PeerNeighbor : AckProbe::PeerHardware;
    case 9U:
        return AckProbe::ControlAWDL;
    default:
        if (!elicit)
            return AckProbe::ControlHardware;
        return peerKnown ? AckProbe::PeerEcho : AckProbe::None;
    }
}

constexpr unsigned kDataRateSteps = 9;
constexpr unsigned kLegacyRateTop = 3;
constexpr unsigned kHoldWindowsMax = 16;

constexpr unsigned dataRateMbps(unsigned step)
{
    constexpr unsigned kRate[kDataRateSteps] = {
        12U, 24U, 36U, 54U, 65U, 78U, 104U, 117U, 130U
    };
    const unsigned slot = step < kDataRateSteps ? step : kDataRateSteps - 1U;
    return kRate[slot];
}

constexpr int htMcsForStep(unsigned step)
{
    if (step <= kLegacyRateTop)
        return -1;
    if (step == 4U)
        return 7;
    return static_cast<int>(step) + 7;
}

struct DataRateState {
    unsigned step = 1;
    unsigned frames = 0;
    unsigned failures = 0;
    unsigned top = kLegacyRateTop;
    unsigned holdWindows = 0;
    unsigned holdLength = 1;
    unsigned failedStep = kDataRateSteps;
};

inline void noteDataResult(DataRateState &state, bool ok)
{
    DataRateState v = state;
    v.frames += 1U;
    if (!ok)
        v.failures += 1U;

    enum Stage { Ongoing, Flooded, WindowFull } stage = Ongoing;
    if (v.failures >= 8U)
        stage = Flooded;
    else if (v.frames >= 64U)
        stage = WindowFull;

    if (stage == Flooded) {
        if (v.step > kLegacyRateTop) {
            v.failedStep = v.step;
            v.holdWindows = v.holdLength;
            const unsigned doubled = v.holdLength << 1;
            v.holdLength = doubled > kHoldWindowsMax ? kHoldWindowsMax : doubled;
        }
        if (v.step > 0U)
            --v.step;
    } else if (stage == WindowFull && v.failures <= 1U) {
        if (v.step >= v.failedStep) {
            v.holdLength = 1U;
            v.failedStep = kDataRateSteps;
        }
        if (v.holdWindows > 0U)
            --v.holdWindows;
        const bool held = ((v.step + 1U) > kLegacyRateTop) && (v.holdWindows > 0U);
        if (v.step < v.top && !held)
            ++v.step;
    }

    if (stage != Ongoing) {
        v.frames = 0U;
        v.failures = 0U;
    }
    state = v;
}

constexpr uint64_t kResendWindowUS = 400000;
constexpr unsigned kResendMaxAttempts = 100;

struct ResendState {
    bool held = false;
    bool pending = false;
    unsigned attempts = 0;
    uint64_t firstUS = 0;
    uint64_t notBeforeUS = 0;
};

constexpr uint64_t resendBackoffUS(unsigned attempts)
{
    switch (attempts) {
    case 0U:
    case 1U:
        return 0U;
    case 2U:
        return 2000U;
    default:
        return 5000U;
    }
}

constexpr bool resendExpired(const ResendState &state, uint64_t nowUS)
{
    if (nowUS < state.firstUS)
        return true;
    if ((nowUS - state.firstUS) >= kResendWindowUS)
        return true;
    return state.attempts >= kResendMaxAttempts;
}

inline bool resendAfterFailure(ResendState &state, uint64_t nowUS)
{
    const bool alive = state.held && !resendExpired(state, nowUS);
    if (!alive) {
        state = ResendState{};
        return false;
    }

    ResendState next = state;
    next.attempts += 1U;
    next.notBeforeUS = nowUS + resendBackoffUS(next.attempts);
    next.pending = true;
    state = next;
    return true;
}

constexpr uint64_t kSyncIdleIntervalUS = 45000;

constexpr bool syncIdleDue(uint64_t nowUS, uint64_t lastSyncUS)
{
    if (nowUS < lastSyncUS)
        return true;
    return (nowUS - lastSyncUS) >= kSyncIdleIntervalUS;
}

constexpr uint64_t kDataActiveWindowUS = 1000000;

constexpr bool dataRecentlyActive(bool ever, uint64_t nowUS, uint64_t lastUS)
{
    if (!ever)
        return false;
    if (nowUS < lastUS)
        return false;
    return (nowUS - lastUS) < kDataActiveWindowUS;
}

constexpr bool syncBeforeData(bool audible, uint64_t nowUS, uint64_t lastSyncUS)
{
    if (!audible)
        return false;
    if (nowUS < lastSyncUS)
        return false;
    return (nowUS - lastSyncUS) >= 110U * 1024U;
}

constexpr bool monitorQueueShouldAllocate(bool attempted, int queue,
                                           int queueGeneration, int generation)
{
    if (!attempted)
        return true;
    return queue >= 0 && queueGeneration != generation;
}

constexpr unsigned fixedChannelFor(bool want149, bool active149, bool restricted149)
{
    if (want149 && active149 && !restricted149)
        return 149U;
    return 6U;
}

constexpr bool validCountry(const char *code)
{
    if (!code)
        return false;
    const bool firstOK = code[0] >= 'A' && code[0] <= 'Z';
    const bool secondOK = code[1] >= 'A' && code[1] <= 'Z';
    return firstOK && secondOK && code[2] == '\0';
}

constexpr uint32_t btCoexModeFor(int requested, uint32_t fallback)
{
    if (requested < 1 || requested > 3)
        return fallback;
    return static_cast<uint32_t>(requested);
}

constexpr bool ackProbeIsPeer(AckProbe probe)
{
    switch (probe) {
    case AckProbe::PeerAWDL:
    case AckProbe::PeerHardware:
    case AckProbe::PeerNeighbor:
    case AckProbe::PeerEcho:
    case AckProbe::PeerForeign:
        return true;
    default:
        return false;
    }
}

constexpr bool ackProbeUsesHardwareSource(AckProbe probe)
{
    switch (probe) {
    case AckProbe::PeerHardware:
    case AckProbe::ControlHardware:
        return true;
    default:
        return false;
    }
}

constexpr unsigned peerTrainDelayUS(unsigned submitted, bool heard, bool pending,
                                    bool attempted)
{
    if (submitted == 0U || submitted >= probeLimit(false, true))
        return 6000000U;
    if (attempted && !pending)
        return 6000000U;
    if (heard || pending)
        return 110U * 1024U;
    return 1000000U;
}

}  // namespace AWDL
