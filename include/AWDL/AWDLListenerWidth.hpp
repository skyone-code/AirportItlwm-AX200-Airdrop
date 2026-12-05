// Listener channel-move pacing: a new channel choice waits for a stable choice
// and a quiet link; a same-channel widening only needs the short widen timers.
#pragma once
#include <stdint.h>

namespace AWDL {

constexpr uint64_t kWidenSettleUS = 3000000;
constexpr uint64_t kWidenQuietUS = 2000000;

enum class MoveWait : uint8_t { None, Settle, DataQuiet, WidenSettle, WidenQuiet };

inline const char *moveWaitName(MoveWait wait)
{
    switch (wait) {
    case MoveWait::Settle:
        return "choice settling";
    case MoveWait::DataQuiet:
        return "waiting for 30 s without data";
    case MoveWait::WidenSettle:
        return "widening: choice settling";
    case MoveWait::WidenQuiet:
        return "widening: waiting for a gap in the data";
    default:
        return "none";
    }
}

namespace listener_width_detail {

enum WaitStage : uint8_t { stageQuiet, stageSettle, stageClear };

inline bool alignedToBlock(unsigned channel, unsigned modBase)
{
    return modBase == 0
        ? (channel & 3U) == 0
        : ((channel - modBase) & 3U) == 0;
}

}  // namespace listener_width_detail

inline MoveWait moveWait(bool widen, uint64_t now, uint64_t sinceUS, uint64_t lastDataUS,
                         uint64_t settleUS, uint64_t quietUS)
{
    using namespace listener_width_detail;

    const uint64_t requiredGap = widen ? kWidenQuietUS : quietUS;
    const uint64_t requiredAge = widen ? kWidenSettleUS : settleUS;

    WaitStage stage;
    if (lastDataUS != 0 && (now - lastDataUS) < requiredGap)
        stage = stageQuiet;
    else if ((now - sinceUS) < requiredAge)
        stage = stageSettle;
    else
        stage = stageClear;

    switch (stage) {
    case stageQuiet:
        return widen ? MoveWait::WidenQuiet : MoveWait::DataQuiet;
    case stageSettle:
        return widen ? MoveWait::WidenSettle : MoveWait::Settle;
    case stageClear:
        return MoveWait::None;
    }
    return MoveWait::None;
}

inline unsigned block80First(unsigned channel)
{
    if (channel >= 149 && channel <= 161 &&
        listener_width_detail::alignedToBlock(channel, 149))
        return 149;
    if (channel >= 36 && channel <= 48 &&
        listener_width_detail::alignedToBlock(channel, 0))
        return 36;
    return 0;
}

inline unsigned group160(unsigned channel)
{
    if (channel >= 36 && channel <= 64)
        return 1U;
    if (channel >= 100 && channel <= 128)
        return 2U;
    if (channel >= 149 && channel <= 177)
        return 3U;
    return 0U;
}

inline uint8_t stationChannelOverlap(bool stationKnown, unsigned stationPrimary,
                                     bool stationIs160, unsigned candidate)
{
    if (!stationKnown)
        return 0;

    const unsigned candidateGroup160 = group160(candidate);
    const bool covers160 = stationIs160 && candidateGroup160 != 0 &&
        group160(stationPrimary) == candidateGroup160;
    if (covers160)
        return 2;

    const unsigned candidateBlock80 = block80First(candidate);
    const bool shares80 = candidateBlock80 != 0 && stationPrimary != candidate &&
        block80First(stationPrimary) == candidateBlock80;
    if (shares80)
        return 1;

    return 0;
}

}  // namespace AWDL
