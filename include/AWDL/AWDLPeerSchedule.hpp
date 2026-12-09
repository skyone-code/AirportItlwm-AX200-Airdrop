// Model of a peer's AWDL channel sequence. It answers two questions only:
// may we transmit now, and when is the peer's next present window.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace AWDL {

constexpr unsigned kPeerSeqEntries = 16;
constexpr uint64_t kPeerScheduleStaleUS = 2000000;
constexpr uint64_t kPeerPauseEarlyUS = 3000;
constexpr uint64_t kPeerResumeLateUS = 1000;
constexpr uint64_t kPeerPauseMaxUS = 150000;
constexpr uint64_t kPeerPauseCeilingUS = 450000;
constexpr uint64_t kPeerEdgeUS = 1500;
constexpr uint32_t kPeerCalibrateFrames = 300;
constexpr uint32_t kPeerCalibrateMaxAwayPercent = 3;
constexpr uint32_t kPeerCalibrateMaxAttempts = 4;   // Then hold offset 0 and stop flipping.
// The peer's phase is offset 0, fixed: calibrate() can only ever return it (see note()).
constexpr bool kPeerPhaseFixed = true;
constexpr uint64_t kPeerPhaseJumpUS = 8192;
constexpr unsigned kPeerDozeMaxEntries = 5;

struct PeerSyncInfo {
    uint16_t awCounter;
    uint16_t downCounterTU;
    uint16_t awPeriodTU;
    uint8_t channels[kPeerSeqEntries];
    uint16_t awExtTU;
    uint16_t awCommonTU;
    uint8_t presenceMode;
    uint8_t slots;   // entries the peer actually announced (value[0] + 1)
};

namespace peer_schedule_detail {

inline uint16_t le16(const uint8_t *bytes)
{
    return static_cast<uint16_t>(bytes[0] | (bytes[1] << 8));
}

inline uint8_t pickChannel(const uint8_t *value)
{
    return value[1] == 1 ? value[7] : value[6];
}

inline bool channelClassValid(uint8_t channel, uint8_t opClass)
{
    if (channel <= 14)
        return opClass >= 81 && opClass <= 84;
    return opClass >= 115 && opClass <= 130;
}

inline uint32_t sequenceIndex(uint32_t eaw, uint8_t offset, unsigned slots)
{
    return (eaw + offset) % (slots == 0 ? kPeerSeqEntries : slots);
}

}  // namespace peer_schedule_detail

inline bool peerSyncFromAction(const uint8_t *frame, size_t length,
                               PeerSyncInfo *out,
                               bool *badSequence = nullptr)
{
    if (badSequence != nullptr)
        *badSequence = false;
    if (frame == nullptr || out == nullptr || length < 40)
        return false;

    PeerSyncInfo parsed{};
    bool haveSync = false;
    bool haveSequence = false;

    const uint8_t *cursor = frame + 40;
    const uint8_t *const end = frame + length;

    while (static_cast<size_t>(end - cursor) >= 3) {
        const uint8_t type = cursor[0];
        const size_t valueBytes =
            static_cast<size_t>(cursor[1]) |
            (static_cast<size_t>(cursor[2]) << 8);

        if (type == 18 && badSequence != nullptr)
            *badSequence = true;
        if (static_cast<size_t>(end - cursor) < 3 + valueBytes)
            return false;

        const uint8_t *value = cursor + 3;
        switch (type) {
        case 4:
            if (valueBytes >= 31) {
                parsed.downCounterTU = peer_schedule_detail::le16(value + 1);
                parsed.awPeriodTU = peer_schedule_detail::le16(value + 5);
                parsed.awCounter = peer_schedule_detail::le16(value + 29);
                parsed.awExtTU = peer_schedule_detail::le16(value + 11);
                parsed.awCommonTU = peer_schedule_detail::le16(value + 13);
                parsed.presenceMode = value[27];

                haveSync = value[27] == 4 &&
                           parsed.awPeriodTU >= 8 && parsed.awPeriodTU <= 64 &&
                           parsed.downCounterTU <=
                               static_cast<uint32_t>(parsed.awPeriodTU) * 4;
            }
            break;

        case 18: {
            if (haveSequence)
                return false;
            // The entry count is the peer's own value[0] + 1, not a fixed 16. An iPhone announces
            // 12 entries, a Mac 16; rejecting anything but 16 dropped the phone's whole slot table
            // and left PeerSchedule permanently invalid.
            const unsigned count = static_cast<unsigned>(value[0]) + 1;
            if (count == 0 || count > kPeerSeqEntries)
                return false;
            if (valueBytes < 6 + 2 * count)
                return false;
            if (value[1] != 1 && value[1] != 3)
                return false;
            if (value[2] != 0 || value[3] != 3 ||
                value[4] != 0xff || value[5] != 0xff)
                return false;

            for (unsigned slot = 0; slot < count; ++slot) {
                const uint8_t low = value[6 + 2 * slot];
                const uint8_t high = value[7 + 2 * slot];
                if (low == 0xff && high == 0xff)
                    continue;

                const uint8_t channel =
                    value[1] == 1 ? high : low;
                const uint8_t opClass =
                    value[1] == 3 ? high : 0;
                if (channel != 0) {
                    if (channel > 177)
                        return false;
                    if (value[1] == 3 &&
                        !peer_schedule_detail::channelClassValid(channel,
                                                                 opClass))
                        return false;
                }
                parsed.channels[slot] = channel;
            }

            parsed.slots = static_cast<uint8_t>(count);
            haveSequence = true;
            if (badSequence != nullptr)
                *badSequence = false;
            break;
        }

        default:
            break;
        }

        cursor += 3 + valueBytes;
    }

    if (!haveSync || !haveSequence)
        return false;
    *out = parsed;
    return true;
}

struct PeerSchedule {
    bool valid;
    uint64_t heardUS;
    uint64_t anchorEndUS;
    uint64_t eawUS;
    uint32_t anchorEaw;
    uint8_t channels[kPeerSeqEntries];
    uint8_t slots;          // entries this peer announced; drives every index and modulo
    uint8_t ourChannel;

    uint32_t bins[kPeerSeqEntries];
    uint32_t binFrames;
    bool calibrated;
    uint8_t offset;
    uint32_t sequenceChanges;
    uint32_t calibrations;
    uint32_t decalibrations;

    uint32_t checkedFrames;
    uint32_t awayFrames;
    uint32_t lastAwayEntry;
    bool multipleAwayEntries;

    bool assumeZero;
    bool refuted;
    uint32_t refutations;

    // Damping. `refutedOffset` is a rotation that was calibrated and then contradicted: it
    // must not be chosen again, or the same frozen bins would pick the same wrong answer
    // every 200 frames and the gate would flip forever. `attempts` bounds how many times a
    // calibration is tried after failures; `gaveUp` then holds offset 0 for the session.
    uint8_t refutedOffset = 0xff;
    uint32_t attempts;
    bool gaveUp;

    void reset()
    {
        const bool preserve = assumeZero;
        *this = PeerSchedule{};
        slots = static_cast<uint8_t>(kPeerSeqEntries);
        assumeZero = preserve;
    }

    // Reverted to the 2026-12-05 semantics: only an entry explicitly naming our channel counts as
    // present. The "channel 0 means our channel" reading made a [6,0,149,0,...] sequence look like
    // 14 of 16 entries and moved every present/away decision, so it is back out pending A/B.
    bool slotPresent(uint8_t channel) const
    {
        return channel == ourChannel;
    }

    bool known() const
    {
        return calibrated || (assumeZero && !refuted);
    }

    // Offset 0 unless a calibration was earned after the assumption was refuted. The wire format
    // defines entry k as the extended AW number modulo 16; see calibrate().
    uint8_t entryOffset() const
    {
        return calibrated ? offset : 0;
    }

    unsigned seqSlots() const
    {
        return slots == 0 ? kPeerSeqEntries : slots;
    }

    unsigned presentEntries() const
    {
        unsigned count = 0;
        for (unsigned slot = 0; slot < seqSlots(); ++slot)
            count += slotPresent(channels[slot]);
        return count;
    }

    void clearEvidence()
    {
        memset(bins, 0, sizeof(bins));
        binFrames = 0;
        checkedFrames = 0;
        awayFrames = 0;
        multipleAwayEntries = false;
    }

    void invalidate()
    {
        valid = false;
        if (calibrated && !kPeerPhaseFixed)
            ++decalibrations;
        calibrated = false;
        refuted = false;
        clearEvidence();
    }

    void note(const PeerSyncInfo &sync, uint64_t nowUS, uint8_t channel)
    {
        const uint64_t periodUS =
            static_cast<uint64_t>(sync.awPeriodTU) * 4 * 1024;
        const uint64_t endUS =
            nowUS + static_cast<uint64_t>(sync.downCounterTU) * 1024;

        if (valid && (slots != sync.slots ||
                      memcmp(channels, sync.channels, sizeof(channels)) != 0)) {
            ++sequenceChanges;
            clearEvidence();
        }

        const bool stale = !fresh(nowUS);
        const bool wrongChannel = channel != ourChannel;
        const bool wrongPeriod = periodUS != eawUS;
        if (valid && (stale || wrongChannel || wrongPeriod)) {
            invalidate();
        } else if (valid && eawUS != 0) {
            uint64_t into = 0;
            const uint32_t predicted = eawAt(endUS, &into);
            const uint32_t expected = sync.awCounter / 4 + 1;
            const bool aligned =
                ((predicted - expected) & 0x3fffU) == 0 &&
                into <= kPeerPhaseJumpUS;
            const bool trailing =
                ((predicted + 1 - expected) & 0x3fffU) == 0 &&
                (eawUS - into) <= kPeerPhaseJumpUS;
            if (!aligned && !trailing)
                invalidate();
        }

        memcpy(channels, sync.channels, sizeof(channels));
        slots = sync.slots == 0 ? static_cast<uint8_t>(kPeerSeqEntries) : sync.slots;
        ourChannel = channel;
        eawUS = periodUS;
        anchorEaw = sync.awCounter / 4;
        anchorEndUS = endUS;
        heardUS = nowUS;
        valid = true;

        // The phase is offset 0, fixed. The wire format defines the entry as the extended AW
        // number modulo 16; ForbiddenItlwm's note says every calibration and the phone's own
        // per-entry receive counts found the same; and this peer's table repeats every 8 entries
        // (149 x6, 0 x2, twice), so rotations 0 and 8 predict the identical table and no
        // calibration on it can produce any other answer. Assuming and calibrating therefore
        // differ only in noise: lock it instead of letting refute/decalibrate flip the gate.
        offset = 0;
        calibrated = true;
        refuted = false;
        attempts = 0;
    }

    bool fresh(uint64_t nowUS) const
    {
        if (!valid)
            return false;
        if (nowUS < heardUS)
            return false;
        return (nowUS - heardUS) < kPeerScheduleStaleUS;
    }

    uint32_t eawAt(uint64_t at, uint64_t *intoUS) const
    {
        const int64_t delta =
            static_cast<int64_t>(at) - static_cast<int64_t>(anchorEndUS);
        const int64_t period = static_cast<int64_t>(eawUS);
        int64_t windows;
        if (delta >= 0) {
            windows = delta / period;
        } else {
            windows = -((-delta + period - 1) / period);
        }
        if (intoUS != nullptr)
            *intoUS = static_cast<uint64_t>(delta - windows * period);
        return static_cast<uint32_t>(
            static_cast<int64_t>(anchorEaw) + 1 + windows);
    }

    bool presentInEntry(uint32_t eaw) const
    {
        return slotPresent(channels[peer_schedule_detail::sequenceIndex(
            eaw, entryOffset(), seqSlots())]);
    }

    uint8_t channelAt(uint64_t at) const
    {
        if (!known() || !fresh(at) || !eawUS)
            return 0;
        uint64_t into = 0;
        return channels[peer_schedule_detail::sequenceIndex(
                            eawAt(at, &into), entryOffset(), seqSlots())];
    }

    void notePeerFrame(uint64_t at, uint8_t heardOn = 0)
    {
        if (!fresh(at) || !eawUS)
            return;

        // The phase is fixed at offset 0 (see note()), so there is nothing for frames to
        // calibrate or to contradict: no bins, no checkedFrames, no flipping.
        if (kPeerPhaseFixed || gaveUp)
            return;

        uint64_t into = 0;
        const uint32_t eaw = eawAt(at, &into);
        if (into < kPeerEdgeUS || (eawUS - into) < kPeerEdgeUS)
            return;

        const bool awayChannel = heardOn != 0 && heardOn != ourChannel;
        if (awayChannel && !known())
            return;

        if (known()) {
            ++checkedFrames;
            const bool matches = awayChannel
                ? channels[peer_schedule_detail::sequenceIndex(
                              eaw, entryOffset(), seqSlots())] == heardOn
                : presentInEntry(eaw);
            if (!matches) {
                multipleAwayEntries |=
                    awayFrames != 0 && lastAwayEntry != eaw;
                lastAwayEntry = eaw;
                ++awayFrames;
            }

            const bool contradiction = checkedFrames >= 200 &&
                multipleAwayEntries &&
                (awayFrames * 10) > checkedFrames;
            if (contradiction) {
                if (calibrated) {
                    // A calibrated offset that contradicts the peer's frames can never be
                    // right, and the bins that produced it are stale evidence: clear them,
                    // and never offer that rotation again.
                    ++decalibrations;
                    refutedOffset = offset;
                    calibrated = false;
                    refuted = true;
                    clearEvidence();
                } else {
                    // The offset-0 assumption was refuted before any calibration: the bins
                    // are the only evidence that can calibrate, so keep them.
                    ++refutations;
                    refuted = true;
                    checkedFrames = 0;
                    awayFrames = 0;
                    multipleAwayEntries = false;
                }
                return;
            }
            if (checkedFrames >= 400) {
                checkedFrames = 0;
                awayFrames = 0;
                multipleAwayEntries = false;
            }
        }

        if (!calibrated && !awayChannel) {
            if (binFrames >= 4096)
                clearEvidence();
            ++bins[eaw % seqSlots()];
            ++binFrames;
            if (binFrames >= kPeerCalibrateFrames)
                calibrate();
        }
    }

    void calibrate()
    {
        // Unreachable now: note() locks offset 0 and notePeerFrame() counts no bins while
        // kPeerPhaseFixed is set. Kept so the rotation scoring stays readable and reversible.
        if (kPeerPhaseFixed || gaveUp)
            return;

        const unsigned count = seqSlots();
        unsigned away = 0;
        for (unsigned slot = 0; slot < count; ++slot) {
            if (!slotPresent(channels[slot]))
                ++away;
        }
        if (away == 0 || away == count)
            return;

        uint32_t scores[kPeerSeqEntries];
        bool usable[kPeerSeqEntries];
        for (unsigned rotation = 0; rotation < count; ++rotation) {
            // A rotation that was calibrated and then contradicted predicts the same table as
            // `refutedOffset`; the same bins would pick it again every retry, and the gate
            // would flip present/away forever.
            bool sameAsRefuted = false;
            if (refutedOffset != 0xff && refutedOffset < count) {
                sameAsRefuted = true;
                for (unsigned slot = 0; slot < count; ++slot) {
                    if (channels[(slot + rotation) % count] !=
                        channels[(slot + refutedOffset) % count]) {
                        sameAsRefuted = false;
                        break;
                    }
                }
            }
            usable[rotation] = !sameAsRefuted;
            uint32_t inAway = 0;
            for (unsigned slot = 0; slot < count; ++slot) {
                if (!slotPresent(
                        channels[(slot + rotation) % count]))
                    inAway += bins[slot];
            }
            scores[rotation] = inAway;
        }

        uint32_t best = 0xffffffffU;
        uint32_t second = 0xffffffffU;
        uint8_t bestOffset = 0;
        uint8_t secondOffset = 0xff;
        for (unsigned rotation = 0; rotation < count; ++rotation) {
            if (!usable[rotation])
                continue;
            const uint32_t inAway = scores[rotation];
            if (inAway < best) {
                second = best;
                secondOffset = bestOffset;
                best = inAway;
                bestOffset = static_cast<uint8_t>(rotation);
            } else if (inAway < second) {
                second = inAway;
                secondOffset = static_cast<uint8_t>(rotation);
            }
        }

        // A peer's 16 entries may repeat with a shorter period, so more than one rotation
        // predicts exactly the same table. Two such rotations are one solution, not ambiguity:
        // a sequence like [6,0,149,0,0,0,0,0] twice ties rotation 0 and 8, and rejecting the tie
        // left such a peer uncalibrated for its whole session.
        bool equivalent = false;
        if (second == best && secondOffset != 0xff &&
            secondOffset != bestOffset) {
            equivalent = true;
            for (unsigned slot = 0; slot < count; ++slot) {
                if (channels[(slot + bestOffset) % count] !=
                    channels[(slot + secondOffset) % count]) {
                    equivalent = false;
                    break;
                }
            }
        }

        ++attempts;
        const bool accept = best != 0xffffffffU &&
            (best * 100) <= (binFrames * kPeerCalibrateMaxAwayPercent) &&
            (second > best || equivalent);
        if (!accept) {
            if (attempts >= kPeerCalibrateMaxAttempts) {
                // Nothing usable is left. Hold offset 0, stop retrying, and stop checking:
                // an unverifiable phase that keeps flipping costs more than a fixed one.
                gaveUp = true;
                refuted = false;
                clearEvidence();
            }
            return;
        }

        offset = bestOffset;
        calibrated = true;
        refuted = false;
        attempts = 0;
        ++calibrations;
        checkedFrames = 0;
        awayFrames = 0;
    }

    uint64_t awUS() const { return eawUS / 4; }

    bool timingUsable(uint64_t at, bool assumeOffsetZero) const
    {
        if (!fresh(at) || !eawUS)
            return false;
        return known() || assumeOffsetZero;
    }

    bool presentForTiming(uint32_t eaw) const
    {
        return slotPresent(channels[peer_schedule_detail::sequenceIndex(
            eaw, entryOffset(), seqSlots())]);
    }

    bool inPresentAwStart(uint64_t at, uint64_t windowUS,
                          bool assumeOffsetZero = false) const
    {
        if (!timingUsable(at, assumeOffsetZero))
            return false;
        uint64_t into = 0;
        const uint32_t eaw = eawAt(at, &into);
        return presentForTiming(eaw) &&
               (into % awUS()) < windowUS;
    }

    uint64_t usUntilPresentAw(uint64_t at,
                              bool assumeOffsetZero = false) const
    {
        if (!timingUsable(at, assumeOffsetZero))
            return 0;

        uint64_t into = 0;
        eawAt(at, &into);
        uint64_t ahead = awUS() - (into % awUS());

        for (unsigned step = 0;
             step < seqSlots() * 4;
             ++step, ahead += awUS()) {
            uint64_t nextInto = 0;
            const uint32_t eaw = eawAt(at + ahead, &nextInto);
            if (presentForTiming(eaw))
                return ahead;
        }
        return 0;
    }

    uint64_t pauseLimitUS(uint64_t at) const
    {
        if (!known() || !fresh(at) || !eawUS)
            return kPeerPauseMaxUS;

        uint64_t into = 0;
        uint32_t eaw = eawAt(at, &into);
        uint64_t limit =
            kPeerPauseEarlyUS + kPeerResumeLateUS + 2000;

        const bool presentNow = presentInEntry(eaw);
        limit += eawUS - into;
        ++eaw;
        if (!presentNow)
            limit -= kPeerPauseEarlyUS;

        for (unsigned slot = 0;
             slot < seqSlots() && !presentInEntry(eaw);
             ++slot, ++eaw)
            limit += eawUS;

        return limit > kPeerPauseCeilingUS
            ? kPeerPauseCeilingUS
            : limit;
    }

    bool shouldPause(uint64_t at) const
    {
        if (!known() || !fresh(at) || !eawUS)
            return false;

        uint64_t into = 0;
        const uint32_t eaw = eawAt(at, &into);
        if (!presentInEntry(eaw))
            return true;

        const bool leaving =
            (eawUS - into) <= kPeerPauseEarlyUS &&
            !presentInEntry(eaw + 1);
        const bool returning =
            into < kPeerResumeLateUS && !presentInEntry(eaw - 1);
        return leaving || returning;
    }

    enum class SendGate : uint8_t { Open, Away, Doze };

    SendGate sendGate(uint64_t at, bool dozing, uint64_t awWindowUS) const
    {
        if (!known() || !fresh(at) || !eawUS)
            return SendGate::Open;
        if (shouldPause(at))
            return SendGate::Away;

        if (!dozing)
            return SendGate::Open;
        uint64_t into = 0;
        eawAt(at, &into);
        if ((into % awUS()) >= awWindowUS)
            return SendGate::Doze;
        return SendGate::Open;
    }
};

constexpr uint64_t kPeerPauseHoldOffUS = 50000;

struct PeerPauseState {
    bool paused;
    uint64_t pausedSinceUS;
    uint64_t pausedTotalUS;
    uint64_t holdOffUntilUS;
    uint32_t pauses;
    uint32_t resumes;
    uint32_t forcedResumes;
    uint32_t commandErrors;
    uint32_t framesHeldBack;
    uint64_t limitUS;

    int step(bool want, uint64_t nowUS,
             uint64_t newLimitUS = kPeerPauseMaxUS)
    {
        const uint64_t allowance =
            limitUS ? limitUS : kPeerPauseMaxUS;
        if (paused && nowUS >= pausedSinceUS &&
            (nowUS - pausedSinceUS) >= allowance) {
            ++forcedResumes;
            holdOffUntilUS = nowUS + kPeerPauseHoldOffUS;
            want = false;
        }

        if (want && nowUS < holdOffUntilUS)
            want = false;
        if (want == paused)
            return 0;

        if (want) {
            paused = true;
            pausedSinceUS = nowUS;
            limitUS = newLimitUS;
            ++pauses;
            return 1;
        }

        paused = false;
        if (nowUS >= pausedSinceUS)
            pausedTotalUS += nowUS - pausedSinceUS;
        ++resumes;
        return -1;
    }
};

constexpr uint64_t kPeerBulkCheckUS = 250000;
constexpr uint32_t kPeerBulkFramesPerSec = 1000;
constexpr uint32_t kPeerQuietFramesPerSec = 300;

struct PeerBulkState {
    uint64_t lastUS;
    uint32_t lastFrames;
    uint32_t quietChecks;
    uint32_t changes;
    bool active;

    bool note(uint64_t nowUS, uint32_t frames)
    {
        if (!lastUS || nowUS < lastUS) {
            lastUS = nowUS;
            lastFrames = frames;
            return active;
        }

        const uint64_t elapsed = nowUS - lastUS;
        if (elapsed < kPeerBulkCheckUS)
            return active;

        const uint64_t perSecond =
            static_cast<uint64_t>(frames - lastFrames) * 1000000 / elapsed;
        lastUS = nowUS;
        lastFrames = frames;

        enum Phase { StillIdle, GoesActive, GoesQuiet, Stays };
        Phase phase;
        if (!active) {
            phase = perSecond >= kPeerBulkFramesPerSec ? GoesActive : StillIdle;
        } else if (perSecond < kPeerQuietFramesPerSec) {
            phase = GoesQuiet;
        } else {
            phase = Stays;
        }

        switch (phase) {
        case GoesActive:
            active = true;
            quietChecks = 0;
            ++changes;
            break;
        case GoesQuiet:
            ++quietChecks;
            if (quietChecks >= 2) {
                active = false;
                quietChecks = 0;
                ++changes;
            }
            break;
        case Stays:
            quietChecks = 0;
            break;
        case StillIdle:
            break;
        }
        return active;
    }
};

}  // namespace AWDL
