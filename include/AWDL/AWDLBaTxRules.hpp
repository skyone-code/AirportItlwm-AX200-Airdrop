// Shared Block Ack send-agreement policy for every peer slot.
#pragma once
#include <stdint.h>

namespace AWDL {

inline bool baTxShouldStart(bool accepted, bool bulkToPeer)
{
    return accepted || bulkToPeer;
}

enum class BaAskStep : uint8_t {
    IdleHold,
    Resting,
    TooSoon,
    PeerAway,
    RoundOver,
    Paused,
    Ask,
};

constexpr uint64_t kBaAskGapUS = 200000;

struct BaAskView {
    bool bulk;
    uint64_t peerLastUS;
    uint64_t restUntilUS;
    uint64_t lastAskUS;
    bool peerAway;
    uint32_t asks;
};

inline BaAskStep baAskStep(const BaAskView &view, uint64_t now, uint64_t idleUS,
                           uint32_t asksMax, uint64_t txPauseUntilUS)
{
    const uint64_t idleGap = now - view.peerLastUS;
    const uint64_t restAt = view.restUntilUS;
    const uint64_t askAt = view.lastAskUS;
    const uint64_t askGap = now - askAt;
    const bool ruled[6] = {
        !view.bulk && idleGap > idleUS,
        restAt != 0 && now < restAt,
        askAt != 0 && askGap < kBaAskGapUS,
        view.peerAway,
        view.asks >= asksMax,
        now < txPauseUntilUS,
    };
    BaAskStep steps[6] = {
        BaAskStep::IdleHold, BaAskStep::Resting, BaAskStep::TooSoon,
        BaAskStep::PeerAway, BaAskStep::RoundOver, BaAskStep::Paused,
    };
    for (int k = 0; k < 6; ++k) {
        if (ruled[k])
            return steps[k];
    }
    return BaAskStep::Ask;
}

constexpr uint64_t kBaProbeUS = 250000;
constexpr uint64_t kBaProbeAskGapUS = 200000;
constexpr uint64_t kBaProbeRecentRxUS = 300000;
constexpr uint32_t kBaProbeMinAsks = 3;
constexpr uint8_t kBaProbeMaxPerDialog = 3;
constexpr uint64_t kBaProbeRetryUS = 5000000;

struct BaProbeView {
    bool receiveSession;
    uint64_t lastRxPayloadUS;
    bool asking;
    uint64_t restUntilUS;
    uint8_t probes;
    uint32_t asks;
    uint64_t lastAskUS;
    uint32_t asksAtProbe = 0;
    uint64_t lastProbeUS = 0;
};

static inline bool probeWindowLeft(const BaProbeView &view, uint64_t now)
{
    const uint8_t opened = view.probes;
    const uint64_t probeGap = now - view.lastProbeUS;
    const uint32_t sinceOpen = view.asks - view.asksAtProbe;
    if (opened == 0)
        return true;
    if (opened >= kBaProbeMaxPerDialog)
        return false;
    if (probeGap < kBaProbeRetryUS)
        return false;
    return view.asks < view.asksAtProbe || sinceOpen >= kBaProbeMinAsks;
}

inline bool baProbeAllowed(const BaProbeView &view, uint64_t now)
{
    const bool rxRecent =
        view.lastRxPayloadUS != 0 && (now - view.lastRxPayloadUS) < kBaProbeRecentRxUS;
    uint32_t mask = 0;
    if (view.receiveSession)
        mask |= 1u << 0;
    if (!rxRecent)
        mask |= 1u << 1;
    if (view.asking)
        mask |= 1u << 2;
    if (view.restUntilUS == 0)
        mask |= 1u << 3;
    return mask == ((1u << 4) - 1u);
}

inline bool baProbeDue(const BaProbeView &view, uint64_t now, bool filterOff,
                       uint32_t asksMax, uint64_t txPauseUntilUS, bool peerAway)
{
    const uint64_t sinceAsk = now - view.lastAskUS;
    uint32_t gate = 0;
    if (baProbeAllowed(view, now))
        gate |= 1u << 0;
    if (probeWindowLeft(view, now))
        gate |= 1u << 1;
    if (filterOff)
        gate |= 1u << 2;
    if (view.asks >= kBaProbeMinAsks && view.asks < asksMax)
        gate |= 1u << 3;
    if (now >= txPauseUntilUS)
        gate |= 1u << 4;
    if (sinceAsk >= kBaProbeAskGapUS)
        gate |= 1u << 5;
    if (!peerAway)
        gate |= 1u << 6;
    return gate == ((1u << 7) - 1u);
}

template <typename Slot>
inline bool baProbeOpen(const Slot *slots, unsigned count, uint64_t now)
{
    const Slot *p = slots;
    unsigned remaining = count;
    while (remaining > 0) {
        if (now < p->probeUntilUS)
            return true;
        ++p;
        --remaining;
    }
    return false;
}

}  // namespace AWDL
