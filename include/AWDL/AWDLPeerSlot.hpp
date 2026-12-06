// Per-peer listener state: firmware station, RX/TX Block Ack sessions,
// aggregate queue, pause bookkeeping and the bulk detectors.
#pragma once
#include <string.h>
#include "AWDL/AWDLBlockAck.hpp"
#include "AWDL/AWDLAmsdu.hpp"
#include "AWDL/AWDLPeerSchedule.hpp"

namespace AWDL {

constexpr uint8_t kFirstPeerStation = 3;
constexpr uint8_t kChannel6Station = 4;
constexpr unsigned kMaxPeerSlots = 12;

inline uint8_t stationForSlot(unsigned slot)
{
    if (slot == 0)
        return kFirstPeerStation;
    return static_cast<uint8_t>(kChannel6Station + slot);
}

struct PeerSlot {
    uint8_t station = kFirstPeerStation;
    int failedGen = -1;
    uint8_t addr[6] = {};
    bool added = false;
    bool adding = false;
    bool accepted = false;
    uint32_t epoch = 0;
    uint32_t width = 0;
    uint64_t lastUS = 0;
    // D1: the last unicast data received from this peer and the last one sent to it, kept apart because IO80211
    // tracks the two separately when it decides a cached peer has gone quiet. lastUS stays "any activity".
    uint64_t rxLastUS = 0;
    uint64_t txLastUS = 0;

    PendingAddbaRequests requests;
    uint8_t rxTids = 0;
    uint8_t rxTidTeardown = 0;
    uint8_t rxIdleTids = 0;
    uint8_t rxTidToken[8] = {};
    uint64_t rxTidLastUS[8] = {};
    uint8_t answer[kAddbaResponseLength] = {};
    size_t answerLength = 0;
    uint8_t answerTid = 0;
    uint64_t answerRetryUS = 0;

    int delbaWaitTid = -1;
    int delbaWaitGen = -1;
    uint32_t delbaWaitEpoch = 0;
    uint32_t delbaTries = 0;
    uint16_t delbaAttemptId = 0;
    uint8_t delbaResult = 0;
    uint64_t delbaDeadlineUS = 0;
    uint64_t delbaNextTryUS = 0;

    int txState = 0;
    int txQueue = -1;
    uint16_t txSeq = 0;
    uint16_t txWindow = 0;
    bool txAmsduAgreed = false;
    AmsduTlcState amsduTlc{};
    uint8_t txToken = 0x5a;
    BaTxBulkState txBulk{};
    uint64_t txLastAskUS = 0;
    uint64_t txRestUntilUS = 0;
    uint64_t txLastAggUS = 0;
    uint64_t txLastNotifUS = 0;
    // 每个 peer station 自己的最近一次 BA 速率上报，与它占哪个槽无关。槽 0 另有一份全局副本
    // (awdlCoexBaTxLastRate)，只有它被读出来过；其余槽的 tx_rate 一直没人保存，于是"HE 到底在不在用"
    // 只能靠 HeDemotes 猜。这里让每个槽都留一份，按槽读 rate 的 mod 字段即可判断调制方式。
    uint32_t txLastRate = 0;
    uint32_t txRateNotifs = 0;
    bool queueAllocPending = false;
    uint64_t txFailedUS = 0;
    uint32_t aggFailStreak = 0;

    uint8_t probeTried = 0;
    uint32_t probeAsks = 0;
    uint64_t probeLastUS = 0;
    uint64_t probeUntilUS = 0;
    uint64_t lastRxPayloadUS = 0;

    uint32_t txFrames = 0;
    uint32_t txAsks = 0;

    uint32_t diagTxBulk = 0;
    uint32_t diagRxBulk = 0;
    uint16_t diagRxWidth = 0;
    uint8_t diagRxChannel = 0;

    PeerSchedule schedule{};
    uint32_t scheduleToken = 0;
    uint64_t scheduleRxUS = 0;
    uint32_t txAggFrames = 0;
    uint64_t gateSinceUS = 0;
    uint64_t gateLimitUS = 0;
    uint8_t gateKind = 0;

    PeerPauseState pause{};
    PeerBulkState bulk{};
    bool resumePending = false;
    uint64_t resumeRetryUS = 0;
    uint32_t resumeFailStreak = 0;

    // What this peer's own bulk frames showed about its modulation, taken from the rate the
    // firmware reported for them: HE at all, how wide, how many streams, and the highest MCS it was
    // seen decoding at one and at two streams. The transmit side picks our rate from this record,
    // not from a ladder of attempts that went unanswered.
    bool heHeard = false;
    bool vhtHeard = false;
    bool wide80Heard = false;
    uint8_t heNss = 0;
    uint8_t vhtNss = 0;
    uint8_t heMcs[3] = {0, 0, 0};
    uint8_t vhtMcs[3] = {0, 0, 0};
    // HE went unanswered for a whole window: this peer keeps VHT 80 for the rest of its session,
    // and its next bulk frame clears the flag.
    bool heDemoted = false;
    // HE answered, but not at the top of its ladder: a window that failed while the table carried
    // 1024-QAM gets one more HE attempt with the table capped at MCS 9. Only a second failing window,
    // now without 1024-QAM, demotes the peer to VHT - losing two MCS steps is cheaper than losing HE.
    bool heMcsCapped = false;
};

inline bool samePeer(const uint8_t *a, const uint8_t *b)
{
    return a != nullptr && b != nullptr && memcmp(a, b, 6) == 0;
}

namespace peer_slot_detail {

// First slot among `usable` for which `match` holds; null when none.
template <class Match>
inline PeerSlot *findSlot(PeerSlot *slots, unsigned usable, Match match)
{
    for (unsigned index = 0; index < usable; ++index) {
        if (match(slots[index]))
            return &slots[index];
    }
    return nullptr;
}

inline bool stationActive(const PeerSlot &slot)
{
    return slot.added || slot.adding;
}

inline bool stationFree(const PeerSlot &slot)
{
    return !slot.added && !slot.adding;
}

inline bool addressIs(const PeerSlot &slot, const uint8_t *peer)
{
    return samePeer(slot.addr, peer);
}

inline bool requestMatches(const PeerSlot &slot, const uint8_t *peer)
{
    return stationFree(slot) && samePeer(slot.requests.peer(), peer);
}

inline bool isVacant(const PeerSlot &slot)
{
    return stationFree(slot) && slot.requests.empty();
}

inline bool stationWithin(unsigned slot, unsigned stations)
{
    return stationForSlot(slot) < stations;
}

}  // namespace peer_slot_detail

inline bool isPeerStation(unsigned station)
{
    if (station == kFirstPeerStation)
        return true;
    return station > kChannel6Station &&
           station <= stationForSlot(kMaxPeerSlots - 1);
}

template <typename T, unsigned N>
struct BoundedFifo {
    bool empty() const { return queued == 0; }
    bool full() const { return queued == N; }
    unsigned size() const { return queued; }

    bool push(const T &item)
    {
        if (queued == N)
            return false;
        items[(readAt + queued) % N] = item;
        ++queued;
        return true;
    }

    bool pop(T &item)
    {
        if (queued == 0)
            return false;
        item = items[readAt];
        readAt = (readAt + 1) % N;
        --queued;
        return true;
    }

    const T &front() const { return items[readAt]; }

private:
    T items[N]{};
    unsigned readAt = 0;
    unsigned queued = 0;
};

inline PeerSlot *addedSlotFor(PeerSlot *slots, unsigned usable,
                              const uint8_t *peer)
{
    return peer_slot_detail::findSlot(slots, usable, [&](const PeerSlot &s) {
        return s.added && peer_slot_detail::addressIs(s, peer);
    });
}

inline PeerSlot *ownedSlotFor(PeerSlot *slots, unsigned usable,
                              const uint8_t *peer)
{
    return peer_slot_detail::findSlot(slots, usable, [&](const PeerSlot &s) {
        return peer_slot_detail::stationActive(s) &&
               peer_slot_detail::addressIs(s, peer);
    });
}

inline PeerSlot *slotForRequest(PeerSlot *slots, unsigned usable,
                                const uint8_t *peer, int generation,
                                unsigned firstFree = 0)
{
    if (usable == 0)
        return nullptr;

    if (usable == 1) {
        const bool taken =
            (slots[0].added || slots[0].adding) && !samePeer(slots[0].addr, peer);
        return taken ? nullptr : slots;
    }

    PeerSlot *matched = peer_slot_detail::findSlot(
        slots, usable, [&](const PeerSlot &slot) {
            const bool stationMatch = peer_slot_detail::stationActive(slot) &&
                                       peer_slot_detail::addressIs(slot, peer);
            return stationMatch || peer_slot_detail::requestMatches(slot, peer);
        });
    if (matched != nullptr)
        return matched;

    const unsigned begin = firstFree < usable ? firstFree : 0;
    for (unsigned i = begin; i < usable; ++i) {
        PeerSlot &slot = slots[i];
        if (peer_slot_detail::isVacant(slot) &&
            (i == 0 || slot.failedGen != generation))
            return &slot;
    }
    return nullptr;
}

inline unsigned firstSkippedSlots(unsigned skip, unsigned usable)
{
    if (usable > 1 && skip != 0)
        return skip < usable ? skip : usable - 1;
    return 0;
}

inline unsigned usablePeerSlots(bool several, unsigned firmwareStations)
{
    if (!several)
        return 1;

    const unsigned stations = firmwareStations != 0 ? firmwareStations : 16;
    unsigned slots = 1;
    while (slots < kMaxPeerSlots &&
           peer_slot_detail::stationWithin(slots, stations))
        ++slots;
    return slots;
}

}  // namespace AWDL
