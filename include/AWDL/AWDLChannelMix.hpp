// Read-only view of nearby 5 GHz AirDrop channel plans.  No routine in this
// header retunes the radio or changes a schedule.
#pragma once
#include <stdint.h>
#include <string.h>
#include <AWDL/AWDLChannels.hpp>

namespace AWDL {

constexpr unsigned kPlanSlots = 16;
constexpr uint8_t kUnknownChannel = 0xff;

inline bool isFiveGHz(unsigned channel)
{
    return channel >= 36U && channel <= 177U;
}

struct PlanFiveGHz {
    uint8_t home = 0;
    uint8_t homeSlots = 0;
    uint8_t second = 0;
    uint8_t secondSlots = 0;
    uint16_t secondMask = 0;
};

namespace channel_mix_detail {

inline unsigned countChannel(const uint8_t (&plan)[kPlanSlots], unsigned channel)
{
    unsigned tally = 0;
    for (unsigned slot = 0; slot < kPlanSlots; ++slot) {
        if (plan[slot] == channel)
            ++tally;
    }
    return tally;
}

// Most-named 5 GHz channel after excluding two skipped channels; tie breaks
// toward the lower channel number.
inline unsigned mostNamed(const uint8_t (&plan)[kPlanSlots], unsigned skipA,
                          unsigned skipB)
{
    unsigned winner = 0;
    unsigned winnerVotes = 0;

    for (unsigned slot = 0; slot < kPlanSlots; ++slot) {
        const unsigned candidate = plan[slot];
        if (!isFiveGHz(candidate) || candidate == skipA ||
            candidate == skipB)
            continue;

        const unsigned votes = countChannel(plan, candidate);
        const bool takesLead = votes > winnerVotes ||
                              (votes == winnerVotes &&
                               (winner == 0 || candidate < winner));
        if (takesLead) {
            winner = candidate;
            winnerVotes = votes;
        }
    }
    return winner;
}

// Accumulate a 16-slot bitmask of every slot holding `channel`.
inline uint16_t slotMaskFor(const uint8_t (&plan)[kPlanSlots], unsigned channel)
{
    uint16_t mask = 0;
    for (unsigned slot = 0; slot < kPlanSlots; ++slot) {
        if (plan[slot] == channel)
            mask = static_cast<uint16_t>(mask | (1U << slot));
    }
    return mask;
}

// Rewrite every slot equal to `from` into `to`; report how many moved.
inline unsigned rewriteMatching(uint8_t *plan, uint8_t from, uint8_t to)
{
    unsigned moved = 0;
    for (unsigned slot = 0; slot < kPlanSlots; ++slot) {
        if (plan[slot] == from) {
            plan[slot] = to;
            ++moved;
        }
    }
    return moved;
}

// Choose the second channel: a validated simulation channel replaces the home
// entries it names; otherwise fall back to the plan's advertised second.
inline unsigned resolveSecondChannel(uint8_t (&listenerPlan)[kPlanSlots],
                                     unsigned home, unsigned station,
                                     unsigned planSecond, unsigned simChannel,
                                     uint16_t simMask)
{
    if (simChannel != 0) {
        const bool simValid = isFiveGHz(simChannel) && simChannel != home &&
                              simChannel != station && home != 0;
        if (!simValid)
            return 0;
        for (unsigned slot = 0; slot < kPlanSlots; ++slot) {
            const bool substituted = ((simMask >> slot) & 1U) != 0;
            if (substituted && listenerPlan[slot] == home)
                listenerPlan[slot] = static_cast<uint8_t>(simChannel);
        }
        return simChannel;
    }
    if (isFiveGHz(planSecond) && planSecond != home && planSecond != station)
        return planSecond;
    return 0;
}

// Copy the slots on `selected` into the second plan; return the count marked.
inline unsigned markSelectedSlots(unsigned selected,
                                  const uint8_t (&listenerPlan)[kPlanSlots],
                                  uint8_t (&secondPlan)[kPlanSlots])
{
    unsigned marked = 0;
    for (unsigned slot = 0; slot < kPlanSlots; ++slot) {
        if (listenerPlan[slot] == selected) {
            secondPlan[slot] = static_cast<uint8_t>(selected);
            ++marked;
        }
    }
    return marked;
}

}  // namespace channel_mix_detail

inline PlanFiveGHz planFiveGHz(const uint8_t (&plan)[kPlanSlots], unsigned home,
                               unsigned station)
{
    PlanFiveGHz result;

    const bool homeUsable =
        isFiveGHz(home) && channel_mix_detail::countChannel(plan, home) != 0;
    const unsigned primary =
        homeUsable ? home
                   : channel_mix_detail::mostNamed(plan, station, 0);

    if (primary == 0)
        return result;

    result.home = static_cast<uint8_t>(primary);
    result.homeSlots = static_cast<uint8_t>(
        channel_mix_detail::countChannel(plan, primary));

    const unsigned secondary =
        channel_mix_detail::mostNamed(plan, primary, station);
    if (secondary == 0)
        return result;

    result.second = static_cast<uint8_t>(secondary);
    result.secondSlots = static_cast<uint8_t>(
        channel_mix_detail::countChannel(plan, secondary));
    result.secondMask = channel_mix_detail::slotMaskFor(plan, secondary);
    return result;
}

struct PlanMix {
    uint32_t plans = 0;
    uint32_t withSecond = 0;
    PlanFiveGHz now{};
    PlanFiveGHz last{};
    uint8_t lastPlan[kPlanSlots] = {};
    uint64_t lastUS = 0;
    uint8_t station = 0;

private:
    static bool changedKey(const PlanFiveGHz &prev, const PlanFiveGHz &next)
    {
        return prev.home != next.home || prev.second != next.second ||
               prev.secondMask != next.secondMask;
    }

public:
    bool note(const uint8_t (&plan)[kPlanSlots], unsigned home,
              unsigned stationChannel, uint64_t nowUS)
    {
        const PlanFiveGHz observed = planFiveGHz(plan, home, stationChannel);
        const bool changed = changedKey(now, observed);

        ++plans;
        now = observed;
        station = static_cast<uint8_t>(
            stationChannel > 255 ? 0 : stationChannel);

        if (observed.second == 0)
            return changed;

        ++withSecond;
        last = observed;
        memcpy(lastPlan, plan, sizeof(lastPlan));
        lastUS = nowUS;
        return changed;
    }
};

struct PeerChannelMix {
    static constexpr unsigned kEntries = 8;

    struct Entry {
        uint8_t addr[6];
        uint8_t channel;
        bool used;
        uint64_t heardUS;
    };

    Entry entries[kEntries] = {};
    uint32_t mixedSeen = 0;
    uint64_t lastMixedUS = 0;
    bool mixed = false;

    struct Counts {
        unsigned on44 = 0;
        unsigned on149 = 0;
        unsigned other = 0;
    };

private:
    bool alive(const Entry &entry, uint64_t nowUS, uint64_t lifeUS) const
    {
        return entry.used && (nowUS - entry.heardUS) < lifeUS;
    }

    static unsigned bucketIndex(uint8_t channel)
    {
        if (channel == 44)
            return 0;
        if (channel == 149)
            return 1;
        return 2;
    }

public:
    Counts counts(uint64_t nowUS, uint64_t lifeUS) const
    {
        unsigned buckets[3] = {0, 0, 0};
        for (unsigned index = 0; index < kEntries; ++index) {
            const Entry &entry = entries[index];
            if (!alive(entry, nowUS, lifeUS))
                continue;
            ++buckets[bucketIndex(entry.channel)];
        }
        Counts result;
        result.on44 = buckets[0];
        result.on149 = buckets[1];
        result.other = buckets[2];
        return result;
    }

    bool note(const uint8_t *addr, uint8_t channel, uint64_t nowUS,
              uint64_t lifeUS)
    {
        Entry *known = nullptr;
        Entry *replacement = nullptr;

        for (unsigned index = 0; index < kEntries; ++index) {
            Entry &entry = entries[index];
            if (entry.used && memcmp(entry.addr, addr, 6) == 0) {
                known = &entry;
                break;
            }

            const bool stale = !alive(entry, nowUS, lifeUS);
            const bool prefer = replacement == nullptr ||
                                (stale ? replacement->used
                                       : entry.heardUS < replacement->heardUS);
            if (prefer)
                replacement = &entry;
        }

        bool changed = false;
        if (known == nullptr) {
            known = replacement;
            memcpy(known->addr, addr, 6);
            known->used = true;
            known->channel = kUnknownChannel;
        }

        if (known->channel != channel)
            changed = true;
        known->channel = channel;
        known->heardUS = nowUS;

        const Counts live = counts(nowUS, lifeUS);
        const bool bothChannels = live.on44 != 0 && live.on149 != 0;
        if (bothChannels) {
            lastMixedUS = nowUS;
            if (!mixed)
                ++mixedSeen;
        }
        if (bothChannels != mixed)
            changed = true;
        mixed = bothChannels;
        return changed;
    }
};

inline unsigned secondChannelPlan(uint8_t (&listenerPlan)[kPlanSlots], unsigned home,
                                  unsigned station, unsigned planSecond,
                                  unsigned simChannel, uint16_t simMask,
                                  uint8_t (&secondPlan)[kPlanSlots])
{
    memset(secondPlan, 0, sizeof(secondPlan));
    const unsigned selected = channel_mix_detail::resolveSecondChannel(
        listenerPlan, home, station, planSecond, simChannel, simMask);
    if (selected == 0)
        return 0;

    const unsigned marked =
        channel_mix_detail::markSelectedSlots(selected, listenerPlan, secondPlan);
    return marked == 0 ? 0 : selected;
}

inline uint8_t advertisedEntry(uint8_t planEntry, uint8_t secondEntry,
                               unsigned home, unsigned second, bool advertise6,
                               uint8_t channel6, unsigned station)
{
    if (planEntry == home)
        return static_cast<uint8_t>(home);
    if (second != 0 && secondEntry == second)
        return static_cast<uint8_t>(second);
    return advertise6 ? channel6 : static_cast<uint8_t>(station);
}

inline uint8_t advertisedEntryZero(uint8_t advertised, uint8_t planEntry,
                                   unsigned home)
{
    if (advertised != 0)
        return advertised;
    if (planEntry != 0 && fixedScheduleChannel(planEntry))
        return planEntry;
    if (home != 0 && home <= 0xff &&
        fixedScheduleChannel(static_cast<uint8_t>(home)))
        return static_cast<uint8_t>(home);
    return 0;
}

struct PlanSubstitution {
    unsigned from = 0;
    unsigned to = 0;
    uint64_t seenUS = 0;
    uint32_t starts = 0;
};

namespace channel_mix_detail {

constexpr uint64_t kFreshWindowUS = 1000000ULL;

inline bool substitutionEligible(bool enabled, unsigned mac, bool macFollowed,
                                  unsigned pick)
{
    return enabled && mac != 0 && !macFollowed && isFiveGHz(mac) &&
           isFiveGHz(pick) && pick != mac;
}

inline bool withinHoldWindow(const PlanSubstitution &state, unsigned mac,
                             unsigned pick, uint64_t nowUS, uint64_t holdUS)
{
    if (state.seenUS == 0 || nowUS < state.seenUS)
        return false;
    const bool heldPair = state.from == mac && state.to == pick;
    const uint64_t limit = heldPair ? holdUS : kFreshWindowUS;
    return (nowUS - state.seenUS) < limit;
}

// Record a new substitution pair; returns whether the pair changed.
inline bool commitSubstitution(PlanSubstitution &state, unsigned source,
                               unsigned target)
{
    if (source == state.from && target == state.to)
        return false;
    if (source != 0)
        ++state.starts;
    state.from = source;
    state.to = target;
    return true;
}

}  // namespace channel_mix_detail

inline bool substitutionUpdate(PlanSubstitution &state, bool enabled,
                               unsigned mac, bool macFollowed, unsigned pick,
                               bool peerNamesPick, uint64_t nowUS,
                               uint64_t holdUS)
{
    unsigned source = 0;
    unsigned target = 0;

    if (channel_mix_detail::substitutionEligible(enabled, mac, macFollowed,
                                                  pick)) {
        if (peerNamesPick)
            state.seenUS = nowUS;

        if (channel_mix_detail::withinHoldWindow(state, mac, pick, nowUS,
                                                 holdUS)) {
            source = mac;
            target = pick;
        }
    }

    return channel_mix_detail::commitSubstitution(state, source, target);
}

inline unsigned substitutePlan(uint8_t plan[kPlanSlots], const PlanSubstitution &state,
                               unsigned home)
{
    if (state.from == 0 || state.to != home)
        return 0;
    return channel_mix_detail::rewriteMatching(
        plan, static_cast<uint8_t>(state.from), static_cast<uint8_t>(state.to));
}

}  // namespace AWDL
