// AWDL master election and the two macOS election input formats.
// Ordering is: master counter, master metric, distance to master, address.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <AWDL/AWDLPeerSchedule.hpp>

namespace AWDL {

constexpr unsigned kElectionPeers = 8;
constexpr uint64_t kElectionPeerStaleUS = 3000000;
constexpr uint64_t kElectionClockStaleUS = 2000000;
constexpr uint32_t kElectionMaxHeight = 10;
constexpr uint64_t kClockEawUS = 64 * 1024;
constexpr int32_t kElectionNoRssi = -1000;
constexpr int32_t kElectionDefaultMinRssi = -78;

struct ElectionView {
    uint8_t master[6], sync[6];
    uint32_t masterCounter, height, masterMetric, selfMetric, selfCounter;
    uint32_t electionId;
};

namespace election_detail {

inline uint16_t loadLe16(const uint8_t *bytes)
{
    return static_cast<uint16_t>(bytes[0] |
                                 (static_cast<uint16_t>(bytes[1]) << 8));
}

inline uint32_t loadLe32(const uint8_t *bytes)
{
    return static_cast<uint32_t>(bytes[0]) |
           (static_cast<uint32_t>(bytes[1]) << 8) |
           (static_cast<uint32_t>(bytes[2]) << 16) |
           (static_cast<uint32_t>(bytes[3]) << 24);
}

inline bool sameAddress(const uint8_t *left, const uint8_t *right)
{
    return memcmp(left, right, 6) == 0;
}

inline void copyAddress(uint8_t *destination, const uint8_t *source)
{
    memcpy(destination, source, 6);
}

inline bool allZero(const uint8_t *bytes, size_t count)
{
    for (size_t index = 0; index < count; ++index) {
        if (bytes[index] != 0)
            return false;
    }
    return true;
}

inline bool nextTlv(const uint8_t *tlvs, size_t length, size_t &cursor,
                    uint8_t &type, const uint8_t *&value, size_t &valueBytes)
{
    if (cursor + 3 > length)
        return false;
    const size_t body = loadLe16(tlvs + cursor + 1);
    if (cursor + 3 + body > length)
        return false;
    type = tlvs[cursor];
    value = tlvs + cursor + 3;
    valueBytes = body;
    cursor += 3 + body;
    return true;
}

inline bool locateTlv(const uint8_t *tlvs, size_t length, uint8_t wanted,
                      size_t minimumValue, const uint8_t **value,
                      size_t *valueLength)
{
    if (!tlvs)
        return false;

    size_t cursor = 0;
    uint8_t type = 0;
    const uint8_t *body = nullptr;
    size_t bodyBytes = 0;
    while (nextTlv(tlvs, length, cursor, type, body, bodyBytes)) {
        if (type == wanted && bodyBytes >= minimumValue) {
            if (value)
                *value = body;
            if (valueLength)
                *valueLength = bodyBytes;
            return true;
        }
    }
    return false;
}

inline const uint8_t *actionTail(const uint8_t *frame, size_t length,
                                 size_t &tailLength)
{
    tailLength = 0;
    if (!frame || length < 40)
        return nullptr;
    tailLength = length - 40;
    return frame + 40;
}

inline int32_t blendRssi(int32_t previous, int32_t sample)
{
    return (3 * previous + sample) / 4;
}

inline int compareU32(uint32_t left, uint32_t right)
{
    if (left < right)
        return -1;
    return left > right ? 1 : 0;
}

inline bool usableAwProfile(const PeerSyncInfo &sync)
{
    return sync.awPeriodTU == 16 && sync.awExtTU == 16 &&
           sync.awCommonTU == 16 &&
           sync.presenceMode >= 1 && sync.presenceMode <= 4;
}

inline int64_t abs64(int64_t value)
{
    return value < 0 ? -value : value;
}

}  // namespace election_detail

inline uint32_t electionRead32(const uint8_t *p)
{
    return election_detail::loadLe32(p);
}

inline bool electionFromTLVs(const uint8_t *tlvs, size_t length,
                             ElectionView *out)
{
    if (!out)
        return false;

    const uint8_t *body = nullptr;
    size_t bodyLength = 0;
    if (!election_detail::locateTlv(tlvs, length, 24, 40, &body, &bodyLength))
        return false;

    ElectionView parsed{};
    memcpy(parsed.master, body, 6);
    memcpy(parsed.sync, body + 6, 6);
    parsed.masterCounter = election_detail::loadLe32(body + 12);
    parsed.height = election_detail::loadLe32(body + 16);
    parsed.masterMetric = election_detail::loadLe32(body + 20);
    parsed.selfMetric = election_detail::loadLe32(body + 24);
    parsed.electionId = election_detail::loadLe32(body + 28);
    parsed.selfCounter = election_detail::loadLe32(body + 36);
    *out = parsed;
    return true;
}

inline bool electionVersionFromTLVs(const uint8_t *tlvs, size_t length,
                                    uint8_t *version)
{
    if (!version)
        return false;

    const uint8_t *body = nullptr;
    size_t bodyLength = 0;
    if (!election_detail::locateTlv(tlvs, length, 21, 1, &body, &bodyLength))
        return false;
    *version = body[0];
    return true;
}

inline bool electionVersionFromAction(const uint8_t *frame, size_t length,
                                      uint8_t *version)
{
    size_t tailLength = 0;
    const uint8_t *tail =
        election_detail::actionTail(frame, length, tailLength);
    return tail && electionVersionFromTLVs(tail, tailLength, version);
}

inline bool electionFromAction(const uint8_t *frame, size_t length,
                               ElectionView *out)
{
    size_t tailLength = 0;
    const uint8_t *tail =
        election_detail::actionTail(frame, length, tailLength);
    return tail && electionFromTLVs(tail, tailLength, out);
}

struct Clock {
    uint64_t anchorEndUS;
    uint32_t anchorEaw;
    uint64_t eawUS;
};

inline Clock ownClock()
{
    Clock local{};
    local.anchorEndUS = kClockEawUS;
    local.anchorEaw = 0;
    local.eawUS = kClockEawUS;
    return local;
}

inline uint32_t clockEawAt(const Clock &clock, uint64_t timeUS,
                           uint64_t *intoUS)
{
    const int64_t delta =
        static_cast<int64_t>(timeUS) - static_cast<int64_t>(clock.anchorEndUS);
    const int64_t width = static_cast<int64_t>(clock.eawUS);
    int64_t windows = 0;
    if (delta >= 0)
        windows = delta / width;
    else
        windows = -((-delta + width - 1) / width);
    if (intoUS)
        *intoUS = static_cast<uint64_t>(delta - windows * width);
    return static_cast<uint32_t>(
        static_cast<int64_t>(clock.anchorEaw) + 1 + windows);
}

inline uint64_t clockEawStart(const Clock &clock, uint32_t eaw)
{
    const uint32_t origin = clock.anchorEaw + 1;
    const int64_t windows = static_cast<int64_t>(
        static_cast<int32_t>(eaw - origin));
    return static_cast<uint64_t>(
        static_cast<int64_t>(clock.anchorEndUS) +
        windows * static_cast<int64_t>(clock.eawUS));
}

inline int64_t clockShiftUS(const Clock &from, const Clock &to)
{
    const int64_t endpointShift =
        static_cast<int64_t>(to.anchorEndUS) -
        static_cast<int64_t>(from.anchorEndUS);
    const int64_t windowShift = static_cast<int64_t>(
        static_cast<int32_t>(to.anchorEaw - from.anchorEaw));
    return endpointShift - windowShift * static_cast<int64_t>(from.eawUS);
}

inline bool clockSameWithin(const Clock &left, const Clock &right,
                            uint64_t toleranceUS)
{
    if (left.eawUS != right.eawUS)
        return false;
    const uint64_t shift = static_cast<uint64_t>(
        election_detail::abs64(clockShiftUS(left, right)));
    return shift <= toleranceUS;
}

inline Clock clockFromSync(const PeerSyncInfo &sync, uint64_t heardUS)
{
    Clock clock{};
    clock.anchorEndUS =
        heardUS + static_cast<uint64_t>(sync.downCounterTU) * 1024;
    clock.anchorEaw = static_cast<uint32_t>(sync.awCounter / 4);
    clock.eawUS =
        static_cast<uint64_t>(sync.awPeriodTU) * 4 * 1024;
    return clock;
}

inline void clockEpoch(const Clock &clock, uint64_t nowUS,
                       uint64_t *epochUS, uint16_t *initialAW)
{
    const uint32_t current = clockEawAt(clock, nowUS, nullptr);
    if (epochUS != nullptr)
        *epochUS = clockEawStart(clock, current);
    if (initialAW != nullptr)
        *initialAW = static_cast<uint16_t>((current << 2) & 0xffff);
}

struct ElectionPeer {
    bool used;
    uint8_t addr[6];
    ElectionView view;
    uint64_t heardUS;
    bool haveSync;
    PeerSyncInfo sync;
    uint64_t syncHeardUS;
    bool haveRssi;
    int32_t rssiDbm;
    bool haveRssi5, haveRssi24, haveVersion;
    int32_t rssi5Dbm, rssi24Dbm;
    uint8_t version;
};

struct AppleElectionInputs {
    uint32_t selfMetric, selfCounter;
    int32_t minRssi5Dbm;
    int32_t hostEdgeDbm;
    bool haveElectionId;
    uint32_t electionId;
};

constexpr uint8_t kElectionProhibitedRoot[6] =
    {0xfe, 0xff, 0xff, 0x00, 0x01, 0x04};
constexpr uint8_t kElectionMinVersion = 0x33;

struct ElectionResult {
    bool following;
    int peer;
    uint8_t master[6], sync[6];
    uint32_t height, masterMetric, masterCounter;
    bool clockValid;
    Clock clock;
    unsigned weakSkipped;
    unsigned legacySkipped, idSkipped, badAwSkipped, olderSkipped, loopSkipped;
};

constexpr size_t kMacOSElectionParamsLength = 0x24;
constexpr size_t kMacOSAdvertisersLength = 0x2c;
constexpr uint64_t kMacOSChoiceStaleUS = 10000000;
constexpr uint64_t kMacOSParentMatchUS = 2000000;

struct MacOSElectionChoice {
    bool valid;
    uint64_t atUS;
    uint32_t hopCount, rootMetric, selfMetric;
    uint16_t electionId;
    uint8_t root[6];
    bool haveParent;
    uint64_t parentAtUS;
    uint8_t parent[6];
};

inline bool parseMacOSElectionParams(const uint8_t *bytes, size_t length,
                                     MacOSElectionChoice *choice,
                                     uint64_t nowUS)
{
    if (!bytes || !choice || length < kMacOSElectionParamsLength)
        return false;
    if (election_detail::loadLe32(bytes + 0x08) != 1)
        return false;

    choice->hopCount = bytes[0x14];
    choice->electionId = election_detail::loadLe16(bytes + 0x12);
    election_detail::copyAddress(choice->root, bytes + 0x16);
    choice->rootMetric = election_detail::loadLe32(bytes + 0x1c);
    choice->selfMetric = election_detail::loadLe32(bytes + 0x20);
    choice->atUS = nowUS;
    choice->valid = true;
    return true;
}

inline bool parseMacOSAdvertisers(const uint8_t *bytes, size_t length,
                                  MacOSElectionChoice *choice, uint64_t nowUS)
{
    if (!bytes || !choice || length < kMacOSAdvertisersLength)
        return false;
    const uint8_t *parent = bytes + 0x26;
    if (election_detail::allZero(parent, 6) || (parent[0] & 1))
        return false;

    election_detail::copyAddress(choice->parent, parent);
    choice->parentAtUS = nowUS;
    choice->haveParent = true;
    return true;
}

namespace election_state {

inline bool live(const ElectionPeer &peer, uint64_t nowUS)
{
    return peer.used &&
           nowUS - peer.heardUS < kElectionPeerStaleUS;
}

inline bool parentClock(const ElectionPeer &parent, uint64_t nowUS,
                        Clock *clock)
{
    if (!parent.haveSync ||
        nowUS - parent.syncHeardUS >= kElectionClockStaleUS ||
        parent.sync.awPeriodTU == 0)
        return false;
    *clock = clockFromSync(parent.sync, parent.syncHeardUS);
    return true;
}

inline bool selfLoop(const ElectionView &view, const uint8_t *self)
{
    return election_detail::sameAddress(view.sync, self) ||
           election_detail::sameAddress(view.master, self);
}

inline bool choiceFresh(const MacOSElectionChoice &choice, uint64_t nowUS)
{
    return choice.valid && nowUS >= choice.atUS &&
           nowUS - choice.atUS < kMacOSChoiceStaleUS;
}

inline const uint8_t *preferredParent(const MacOSElectionChoice &choice)
{
    const bool fresh = choice.haveParent &&
                       choice.parentAtUS <= choice.atUS &&
                       choice.atUS - choice.parentAtUS < kMacOSParentMatchUS;
    if (fresh)
        return choice.parent;
    return choice.hopCount == 1 ? choice.root : nullptr;
}

}  // namespace election_state

struct Election {
    ElectionPeer peers[kElectionPeers];

private:
    void seedSelf(ElectionResult &result, const uint8_t *self,
                  uint32_t selfMetric, uint32_t selfCounter) const
    {
        result.peer = -1;
        memcpy(result.master, self, 6);
        memcpy(result.sync, self, 6);
        result.masterMetric = selfMetric;
        result.masterCounter = selfCounter;
    }

    void seedMacOS(ElectionResult &result, const uint8_t *self,
                   uint32_t selfCounter) const
    {
        result.peer = -1;
        memcpy(result.master, self, 6);
        memcpy(result.sync, self, 6);
        result.masterCounter = selfCounter;
        result.clock = ownClock();
    }

    void adoptPeer(ElectionResult &result, unsigned index,
                   const ElectionPeer &candidate) const
    {
        result.peer = static_cast<int>(index);
        memcpy(result.master, candidate.view.master, 6);
        memcpy(result.sync, candidate.addr, 6);
        result.masterMetric = candidate.view.masterMetric;
        result.masterCounter = candidate.view.masterCounter;
        result.height = candidate.view.height + 1;
    }

public:
    void reset()
    {
        memset(this, 0, sizeof(*this));
    }

    void note(const uint8_t *address, const ElectionView *view,
              const PeerSyncInfo *sync, uint64_t nowUS,
              int32_t rssiDbm = kElectionNoRssi, bool on5GHz = true,
              int version = -1)
    {
        if (!address || !view)
            return;

        int match = -1;
        int vacant = -1;
        const ElectionPeer *cursor = peers;
        for (unsigned index = 0; index < kElectionPeers; ++index, ++cursor) {
            if (cursor->used &&
                election_detail::sameAddress(cursor->addr, address)) {
                match = static_cast<int>(index);
                break;
            }
            if (!cursor->used && vacant < 0)
                vacant = static_cast<int>(index);
        }

        int target = match >= 0 ? match : vacant;
        if (target < 0) {
            target = 0;
            for (unsigned index = 1; index < kElectionPeers; ++index) {
                if (peers[index].heardUS < peers[target].heardUS)
                    target = static_cast<int>(index);
            }
        }

        ElectionPeer &entry = peers[target];
        if (!entry.used ||
            !election_detail::sameAddress(entry.addr, address)) {
            memset(&entry, 0, sizeof(entry));
            election_detail::copyAddress(entry.addr, address);
            entry.used = true;
        }

        entry.view = *view;
        entry.heardUS = nowUS;

        if (sync) {
            entry.sync = *sync;
            entry.syncHeardUS = nowUS;
            entry.haveSync = true;
        }

        if (rssiDbm > kElectionNoRssi && rssiDbm <= 0) {
            entry.rssiDbm = entry.haveRssi
                ? election_detail::blendRssi(entry.rssiDbm, rssiDbm)
                : rssiDbm;
            entry.haveRssi = true;

            bool &bandKnown =
                on5GHz ? entry.haveRssi5 : entry.haveRssi24;
            int32_t &bandRssi =
                on5GHz ? entry.rssi5Dbm : entry.rssi24Dbm;
            bandRssi = bandKnown
                ? election_detail::blendRssi(bandRssi, rssiDbm)
                : rssiDbm;
            bandKnown = true;
        }

        if (version >= 0 && version <= 0xff) {
            entry.version = static_cast<uint8_t>(version);
            entry.haveVersion = true;
        }
    }

    unsigned count(uint64_t nowUS) const
    {
        unsigned live = 0;
        for (unsigned index = 0; index < kElectionPeers; ++index) {
            if (election_state::live(peers[index], nowUS))
                ++live;
        }
        return live;
    }

    ElectionResult run(const uint8_t *self, uint32_t selfMetric,
                       uint32_t selfCounter, uint64_t nowUS,
                       int32_t minRssiDbm = 0) const
    {
        ElectionResult result{};
        seedSelf(result, self, selfMetric, selfCounter);
        result.height = 0;

        const uint8_t *incumbentAddress = self;
        for (unsigned index = 0; index < kElectionPeers; ++index) {
            const ElectionPeer &candidate = peers[index];
            if (!election_state::live(candidate, nowUS))
                continue;
            if (candidate.view.height + 1 > kElectionMaxHeight)
                continue;
            if (minRssiDbm && candidate.haveRssi &&
                candidate.rssiDbm < minRssiDbm) {
                ++result.weakSkipped;
                continue;
            }
            if (election_state::selfLoop(candidate.view, self))
                continue;

            int order = election_detail::compareU32(
                candidate.view.masterCounter, result.masterCounter);
            if (!order) {
                order = election_detail::compareU32(
                    candidate.view.masterMetric, result.masterMetric);
            }
            if (order < 0)
                continue;

            if (!order) {
                const uint32_t currentOffset =
                    result.peer < 0 ? 0 : result.height - 1;
                if (candidate.view.height > currentOffset)
                    continue;
                if (candidate.view.height == currentOffset &&
                    memcmp(candidate.addr, incumbentAddress, 6) <= 0)
                    continue;
            }

            adoptPeer(result, index, candidate);
            incumbentAddress = candidate.addr;
        }

        result.following = result.peer >= 0;
        result.clock = ownClock();
        result.clockValid = false;
        if (result.following) {
            const ElectionPeer &parent = peers[result.peer];
            result.clockValid =
                election_state::parentClock(parent, nowUS, &result.clock);
        }
        return result;
    }

    ElectionResult runApple(const uint8_t *self,
                            const AppleElectionInputs &inputs,
                            uint64_t nowUS) const
    {
        ElectionResult result{};
        seedSelf(result, self, inputs.selfMetric, inputs.selfCounter);

        bool eligible[kElectionPeers] = {};
        for (unsigned index = 0; index < kElectionPeers; ++index) {
            const ElectionPeer &candidate = peers[index];
            if (!election_state::live(candidate, nowUS))
                continue;

            if (candidate.haveVersion &&
                candidate.version < kElectionMinVersion) {
                ++result.legacySkipped;
                continue;
            }
            if (inputs.haveElectionId &&
                candidate.view.electionId != inputs.electionId) {
                ++result.idSkipped;
                continue;
            }

            const bool weak = candidate.haveRssi5
                ? candidate.rssi5Dbm < inputs.minRssi5Dbm
                : candidate.haveRssi24 &&
                      candidate.rssi24Dbm - 10 < inputs.hostEdgeDbm;
            if (weak) {
                ++result.weakSkipped;
                continue;
            }

            if (!candidate.view.masterCounter) {
                ++result.legacySkipped;
                continue;
            }
            if (election_state::selfLoop(candidate.view, self) ||
                election_detail::sameAddress(
                    candidate.view.master, kElectionProhibitedRoot)) {
                ++result.loopSkipped;
                continue;
            }
            if (candidate.haveSync &&
                !election_detail::usableAwProfile(candidate.sync)) {
                ++result.badAwSkipped;
                continue;
            }
            if (candidate.view.height + 1 > kElectionMaxHeight)
                continue;

            eligible[index] = true;
        }

        int winner = -1;
        for (unsigned index = 0; index < kElectionPeers; ++index) {
            if (!eligible[index])
                continue;

            const ElectionView &candidate = peers[index].view;
            bool superseded = false;
            for (unsigned otherIndex = 0;
                 otherIndex < kElectionPeers && !superseded;
                 ++otherIndex) {
                if (!eligible[otherIndex] || otherIndex == index)
                    continue;
                const ElectionView &other = peers[otherIndex].view;
                superseded =
                    election_detail::sameAddress(other.master,
                                                 candidate.master) &&
                    other.masterCounter > candidate.masterCounter;
            }
            if (superseded) {
                ++result.olderSkipped;
                continue;
            }

            if (winner < 0) {
                winner = static_cast<int>(index);
                continue;
            }

            const ElectionView &incumbent = peers[winner].view;
            bool better = false;
            if (!election_detail::sameAddress(candidate.master,
                                              incumbent.master)) {
                better = candidate.masterMetric != incumbent.masterMetric
                    ? candidate.masterMetric > incumbent.masterMetric
                    : memcmp(candidate.master, incumbent.master, 6) > 0;
            } else if (candidate.masterMetric != incumbent.masterMetric) {
                better = candidate.masterMetric > incumbent.masterMetric;
            } else if (candidate.masterCounter != incumbent.masterCounter) {
                better = candidate.masterCounter > incumbent.masterCounter;
            } else {
                better = candidate.height < incumbent.height;
            }
            if (better)
                winner = static_cast<int>(index);
        }

        result.clock = ownClock();
        result.clockValid = false;
        if (winner < 0 ||
            inputs.selfMetric > peers[winner].view.masterMetric) {
            result.following = false;
            return result;
        }

        const ElectionPeer &parent = peers[winner];
        adoptPeer(result, static_cast<unsigned>(winner), parent);
        result.following = true;
        result.clockValid =
            election_state::parentClock(parent, nowUS, &result.clock);
        return result;
    }

    ElectionResult runMacOS(const uint8_t *self,
                            const MacOSElectionChoice &choice,
                            uint64_t nowUS, bool *resolved,
                            uint32_t selfCounter) const
    {
        ElectionResult result{};
        seedMacOS(result, self, selfCounter);
        if (resolved)
            *resolved = false;

        if (!election_state::choiceFresh(choice, nowUS))
            return result;

        result.masterMetric = choice.selfMetric;
        if (choice.hopCount == 0) {
            if (resolved)
                *resolved = true;
            return result;
        }

        const uint8_t *preferred = election_state::preferredParent(choice);
        if (!preferred || election_detail::sameAddress(preferred, self))
            return result;

        int found = -1;
        const ElectionPeer *cursor = peers;
        for (unsigned index = 0; index < kElectionPeers; ++index, ++cursor) {
            if (election_state::live(*cursor, nowUS) &&
                election_detail::sameAddress(cursor->addr, preferred)) {
                found = static_cast<int>(index);
                break;
            }
        }
        if (found < 0)
            return result;

        const ElectionPeer &parent = peers[found];
        result.peer = found;
        result.following = true;
        memcpy(result.master, choice.root, 6);
        memcpy(result.sync, parent.addr, 6);
        result.masterMetric = choice.rootMetric;
        result.masterCounter = parent.view.masterCounter;
        result.height = choice.hopCount;
        result.clockValid =
            election_state::parentClock(parent, nowUS, &result.clock);
        if (resolved)
            *resolved = true;
        return result;
    }
};

}  // namespace AWDL
