// Chooses when to ask firmware for listener airtime.  The trigger is a peer
// plan run that overlaps our channel; without a usable plan a long duty
// session is requested instead.
#pragma once
#include <stdint.h>
#include <AWDL/AWDLPeerSchedule.hpp>
#include <AWDL/AWDLElection.hpp>

namespace AWDL {

constexpr uint64_t kFollowLeadUS = 7000;
constexpr uint64_t kFollowArmWindowUS = 250000;
constexpr uint64_t kFollowMinRunUS = 16 * 1024;
constexpr unsigned kFollowMaxEntries = 6;
constexpr unsigned kFollowHorizonEntries = 17;
constexpr uint32_t kFollowDutyTU = 384;
constexpr uint64_t kFollowDutyPeriodUS = 16ULL * 64 * 1024;

struct FollowRun {
    uint64_t startUS;
    uint64_t endUS;
    unsigned entries;
    bool inProgress;
};

namespace follow_detail {

inline bool usableRun(uint64_t start, uint64_t end, uint64_t nowUS)
{
    const uint64_t effectiveStart = start > nowUS ? start : nowUS;
    if (end <= effectiveStart)
        return false;
    return (end - effectiveStart) >= kFollowMinRunUS;
}

inline bool armable(uint64_t runStart, uint64_t nowUS, uint64_t leadUS,
                    uint64_t *sendAt)
{
    const uint64_t when = runStart > leadUS ? runStart - leadUS : 0;
    *sendAt = when;
    return when > nowUS;
}

// Fill a FollowRun for the run beginning at entry `ahead`, of `length` entries,
// returning true only when enough of it remains after `nowUS`.
inline bool emitRun(unsigned ahead, unsigned length, uint64_t slotUS,
                    uint64_t origin, uint64_t nowUS, FollowRun *out)
{
    const uint64_t start = origin + static_cast<uint64_t>(ahead) * slotUS;
    const uint64_t end = start + static_cast<uint64_t>(length) * slotUS;
    if (!usableRun(start, end, nowUS))
        return false;
    out->startUS = start;
    out->endUS = end;
    out->entries = length;
    out->inProgress = ahead == 0;
    return true;
}

inline bool dutyDue(uint64_t lastDutyUS, uint64_t nowUS)
{
    return lastDutyUS == 0 || (nowUS - lastDutyUS) >= kFollowDutyPeriodUS;
}

// Session length in TU for a session ending at `endUS`; 0 when too short.
inline uint32_t clampDurationTU(uint64_t nowUS, uint64_t endUS)
{
    if (endUS <= nowUS || (endUS - nowUS) < kFollowMinRunUS)
        return 0;
    const uint64_t tu = (endUS - nowUS) / 1024;
    const uint64_t ceiling = kFollowMaxEntries * 64;
    return static_cast<uint32_t>(tu > ceiling ? ceiling : tu);
}

// Walk the next kFollowHorizonEntries entries, grouping consecutive entries
// the predicate marks present into runs; emit the first run with enough time
// left. `present` reports whether an entry index holds our channel.
inline bool scheduleUsable(const PeerSchedule &schedule, uint64_t nowUS,
                           FollowRun *out)
{
    return out != nullptr && schedule.fresh(nowUS) && schedule.known() &&
           schedule.eawUS != 0;
}

template <class Predicate>
inline bool scanHorizon(uint32_t cursor, uint64_t origin, uint64_t slotUS,
                        uint64_t nowUS, FollowRun *out, Predicate present)
{
    for (unsigned ahead = 0; ahead < kFollowHorizonEntries; ++ahead) {
        if (!present(cursor + ahead))
            continue;

        unsigned length = 0;
        while (length < kFollowMaxEntries && present(cursor + ahead + length))
            ++length;

        if (!emitRun(ahead, length, slotUS, origin, nowUS, out)) {
            ahead += length - 1;
            continue;
        }
        return true;
    }
    return false;
}

}  // namespace follow_detail

inline bool nextPeerRun(const PeerSchedule &schedule, uint64_t nowUS,
                        FollowRun *out)
{
    if (!follow_detail::scheduleUsable(schedule, nowUS, out))
        return false;

    uint64_t intoCurrent = 0;
    const uint32_t cursor = schedule.eawAt(nowUS, &intoCurrent);
    const uint64_t origin = nowUS - intoCurrent;

    return follow_detail::scanHorizon(
        cursor, origin, schedule.eawUS, nowUS, out,
        [&](uint32_t entry) { return schedule.presentInEntry(entry); });
}

enum class FollowAction : uint8_t { None, SendNow, Arm, Duty };

struct FollowDecision {
    FollowAction action;
    uint64_t sendAtUS;
    uint64_t endUS;
    unsigned entries;
    uint64_t runStartUS = 0;
};

namespace follow_detail {

// Apply the arm/send-now outcome for a located run onto the decision.
inline void applyRunDecision(const FollowRun &run, uint64_t nowUS,
                             uint64_t leadUS, FollowDecision &decision)
{
    uint64_t sendAt = 0;
    const bool armLater = armable(run.startUS, nowUS, leadUS, &sendAt);

    decision.endUS = run.endUS;
    decision.entries = run.entries;
    decision.runStartUS = run.startUS;

    if (run.inProgress || !armLater) {
        decision.action = FollowAction::SendNow;
    } else if ((sendAt - nowUS) <= kFollowArmWindowUS) {
        decision.action = FollowAction::Arm;
        decision.sendAtUS = sendAt;
    }
}

// Shared decide skeleton: locate a run through `locate`; apply its arm outcome,
// otherwise fall back to a duty session when allowed and due.
template <class Locate>
inline FollowDecision decideFromRun(Locate locate, uint64_t nowUS,
                                    uint64_t leadUS, bool dutyAllowed,
                                    uint64_t lastDutyUS)
{
    FollowDecision decision{FollowAction::None, 0, 0, 0};
    FollowRun run{};
    if (locate(run)) {
        applyRunDecision(run, nowUS, leadUS, decision);
        return decision;
    }
    if (dutyAllowed && dutyDue(lastDutyUS, nowUS))
        decision.action = FollowAction::Duty;
    return decision;
}

}  // namespace follow_detail

inline FollowDecision followDecide(const PeerSchedule *schedule, uint64_t nowUS,
                                   uint64_t lastDutyUS)
{
    return follow_detail::decideFromRun(
        [&](FollowRun &run) {
            return schedule != nullptr &&
                   nextPeerRun(*schedule, nowUS, &run);
        },
        nowUS, kFollowLeadUS, true, lastDutyUS);
}

constexpr uint64_t kPlanEawUS = 64 * 1024;

inline bool nextPlanRun(const uint8_t (&plan)[16], uint8_t ourChannel,
                        uint64_t nowUS, const Clock &clock, FollowRun *out)
{
    if (out == nullptr || ourChannel == 0 || clock.eawUS == 0)
        return false;

    uint64_t intoCurrent = 0;
    const uint32_t cursor = clockEawAt(clock, nowUS, &intoCurrent);
    const uint64_t origin = nowUS - intoCurrent;
    const uint64_t slotUS = clock.eawUS;

    return follow_detail::scanHorizon(
        cursor, origin, slotUS, nowUS, out,
        [&](uint32_t entry) { return plan[entry % 16] == ourChannel; });
}

inline bool nextPlanRun(const uint8_t (&plan)[16], uint8_t ourChannel,
                        uint64_t nowUS, FollowRun *out)
{
    return nextPlanRun(plan, ourChannel, nowUS, ownClock(), out);
}

inline FollowDecision followDecidePlan(const uint8_t (*plan)[16],
                                       uint8_t ourChannel, uint64_t nowUS,
                                       uint64_t lastDutyUS,
                                       const Clock &clock = ownClock(),
                                       uint64_t leadUS = kFollowLeadUS)
{
    return follow_detail::decideFromRun(
        [&](FollowRun &run) {
            return plan != nullptr &&
                   nextPlanRun(*plan, ourChannel, nowUS, clock, &run);
        },
        nowUS, leadUS, plan == nullptr, lastDutyUS);
}

namespace follow_detail {

inline void countPlanChannels(const uint8_t (&plan)[16], uint8_t ours,
                              uint8_t station, unsigned buckets[3])
{
    for (unsigned slot = 0; slot < 16; ++slot) {
        unsigned bucket = 2;
        if (plan[slot] == ours)
            bucket = 0;
        else if (plan[slot] == station)
            bucket = 1;
        ++buckets[bucket];
    }
}

}  // namespace follow_detail

inline void planCounts(const uint8_t (&plan)[16], uint8_t ours,
                       uint8_t station, unsigned *listener,
                       unsigned *stationSlots, unsigned *other)
{
    unsigned buckets[3] = {0, 0, 0};
    follow_detail::countPlanChannels(plan, ours, station, buckets);

    if (listener != nullptr)
        *listener = buckets[0];
    if (stationSlots != nullptr)
        *stationSlots = buckets[1];
    if (other != nullptr)
        *other = buckets[2];
}

inline uint32_t followDurationTU(uint64_t nowUS, uint64_t endUS)
{
    return follow_detail::clampDurationTU(nowUS, endUS);
}

inline bool ch6SessionAllowed(bool ch6Ready, uint8_t stationChannel,
                              uint8_t ch6Channel = 6)
{
    return ch6Ready && stationChannel != ch6Channel;
}

namespace follow_detail {

// Count explicit station entries already held in the listener plan.
inline unsigned stationSlotCount(const uint8_t (&listenerPlan)[16], uint8_t ours,
                                 uint8_t station)
{
    unsigned count = 0;
    if (station != 0 && station != ours) {
        for (unsigned slot = 0; slot < 16; ++slot) {
            if (listenerPlan[slot] == station)
                ++count;
        }
    }
    return count;
}

// One sweep filling free entries that follow an ours entry; keeps the trailing
// free entry free when station airtime must be preserved.
inline unsigned fillTrailingPass(uint8_t (&listenerPlan)[16], uint8_t ours,
                                 bool retainTrailingZero)
{
    unsigned filled = 0;
    for (unsigned slot = 0; slot < 16; ++slot) {
        const bool freeSlot = listenerPlan[slot] == 0;
        const bool precededByOurs =
            listenerPlan[(slot + 15) % 16] == ours;
        if (!freeSlot || !precededByOurs)
            continue;
        if (retainTrailingZero && listenerPlan[(slot + 1) % 16] != 0)
            continue;
        listenerPlan[slot] = ours;
        ++filled;
    }
    return filled;
}

}  // namespace follow_detail

inline unsigned extendListenerPlan(uint8_t (&listenerPlan)[16], uint8_t ours,
                                   uint8_t station, bool scanActive)
{
    if (ours == 0 || scanActive)
        return 0;

    const bool retainTrailingZero =
        follow_detail::stationSlotCount(listenerPlan, ours, station) < 2;

    unsigned filled = 0;
    filled += follow_detail::fillTrailingPass(listenerPlan, ours,
                                               retainTrailingZero);
    filled += follow_detail::fillTrailingPass(listenerPlan, ours,
                                               retainTrailingZero);
    return filled;
}

}  // namespace AWDL
