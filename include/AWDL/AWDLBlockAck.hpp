// Block Ack control frames and the small traffic trackers that decide when
// aggregation is worth enabling. All layouts are little-endian 802.11 action
// frames; no state here touches the radio directly.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace AWDL {

// A 64-entry receive reorder buffer caps the phone at 62 frames per A-MPDU (its window minus two in flight).
// HE allows 256, which the firmware takes as the bound instead.
constexpr uint16_t kBaWindowMax = 256;
constexpr size_t kAddbaResponseLength = 33;

struct AddbaRequest {
    uint8_t peer[6];
    uint8_t bssid[6];
    uint8_t token;
    uint8_t tid;
    bool immediate;
    bool amsdu;
    uint16_t window;
    uint16_t ssn;
};

namespace ba_detail {

inline uint16_t loadLe16(const uint8_t *bytes)
{
    return static_cast<uint16_t>(bytes[0] | (bytes[1] << 8));
}

inline void storeLe16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = static_cast<uint8_t>(value);
    bytes[1] = static_cast<uint8_t>(value >> 8);
}

inline uint16_t sequenceField(uint16_t sequence)
{
    return static_cast<uint16_t>(sequence << 4);
}

inline void copyMac(uint8_t *destination, const uint8_t *source)
{
    const uint8_t *src = source;
    uint8_t *dst = destination;
    for (unsigned index = 0; index < 6; ++index)
        *dst++ = *src++;
}

inline bool sameMac(const uint8_t *left, const uint8_t *right)
{
    for (unsigned index = 0; index < 6; ++index) {
        if (left[index] != right[index])
            return false;
    }
    return true;
}

inline unsigned firstSetBit(uint8_t mask)
{
    return static_cast<unsigned>(__builtin_ctz(mask));
}

// #155: the highest pending TID. A camera session's realtime flow is TID 7, the bulk one is TID 0; the
// lowest-first take() answered TID 0's batch ADDBA first and starved the realtime flow for a whole
// station setup. Peers are still picked lowest-first (firstSetBit): only the TID order flips.
inline unsigned lastSetBit(uint8_t mask)
{
    return static_cast<unsigned>(31 - __builtin_clz(static_cast<unsigned>(mask)));
}

inline void writeActionPrefix(uint8_t *frame, const uint8_t *destination,
                              const uint8_t *source, const uint8_t *bssid,
                              uint16_t sequence, uint8_t token,
                              uint8_t action)
{
    memset(frame, 0, kAddbaResponseLength);
    frame[0] = 0xd0;
    copyMac(frame + 4, destination);
    copyMac(frame + 10, source);
    copyMac(frame + 16, bssid);
    storeLe16(frame + 22, sequenceField(sequence));
    frame[24] = 3;
    frame[25] = action;
    frame[26] = token;
}

inline uint16_t blockAckParameters(bool amsdu, uint8_t tid, uint16_t window)
{
    const unsigned amsduBit = amsdu ? 1U : 0U;
    return static_cast<uint16_t>(
        amsduBit | 2U | (static_cast<unsigned>(tid) << 2) |
        (static_cast<unsigned>(window) << 6));
}

}  // namespace ba_detail

struct PendingAddbaRequests {
    bool empty() const { return pending == 0; }

    const uint8_t *peer() const
    {
        if (pending == 0)
            return nullptr;
        return requests[ba_detail::firstSetBit(pending)].peer;
    }

    bool has(unsigned tid) const
    {
        if (tid >= 8)
            return false;
        return (pending & static_cast<uint8_t>(1U << tid)) != 0;
    }

    void clear() { pending = 0; }

    void discard(unsigned tid)
    {
        if (!has(tid))
            return;
        pending &= static_cast<uint8_t>(~(1U << tid));
    }

    void keepPeer(const uint8_t *peerAddress)
    {
        if (pending == 0)
            return;
        const uint8_t *current =
            requests[ba_detail::firstSetBit(pending)].peer;
        if (!ba_detail::sameMac(current, peerAddress))
            clear();
    }

    bool note(const AddbaRequest &request)
    {
        if (!request.immediate || request.tid >= 8)
            return false;
        if (pending != 0) {
            const uint8_t *current =
                requests[ba_detail::firstSetBit(pending)].peer;
            if (!ba_detail::sameMac(current, request.peer))
                return false;
        }

        requests[request.tid] = request;
        pending |= static_cast<uint8_t>(1U << request.tid);
        return true;
    }

    bool take(uint8_t blocked, AddbaRequest &request)
    {
        const uint8_t ready = static_cast<uint8_t>(pending & ~blocked);
        if (ready == 0)
            return false;

        const unsigned tid = ba_detail::lastSetBit(ready);
        request = requests[tid];
        discard(tid);
        return true;
    }

private:
    uint8_t pending = 0;
    AddbaRequest requests[8]{};
};

inline bool parseAddbaRequest(const uint8_t *frame, size_t length,
                              const uint8_t *own, AddbaRequest *out)
{
    if (frame == nullptr || own == nullptr || out == nullptr)
        return false;
    if (length < kAddbaResponseLength || frame[0] != 0xd0)
        return false;
    if (!ba_detail::sameMac(frame + 4, own) || frame[24] != 3 ||
        frame[25] != 0)
        return false;

    const uint16_t parameters = ba_detail::loadLe16(frame + 27);
    const unsigned tid = (parameters >> 2) & 15U;
    if (tid >= 8)
        return false;

    ba_detail::copyMac(out->peer, frame + 10);
    ba_detail::copyMac(out->bssid, frame + 16);
    out->token = frame[26];
    out->tid = static_cast<uint8_t>(tid);
    out->immediate = (parameters & 2U) != 0;
    out->amsdu = (parameters & 1U) != 0;

    const uint16_t requested = parameters >> 6;
    out->window = (requested == 0 || requested > kBaWindowMax)
        ? kBaWindowMax : requested;
    out->ssn = static_cast<uint16_t>(
        ba_detail::loadLe16(frame + 31) >> 4);
    return true;
}

inline bool isAddbaFrame(const uint8_t *frame, size_t length)
{
    if (frame == nullptr || length != kAddbaResponseLength)
        return false;
    if (frame[0] != 0xd0 || frame[24] != 3)
        return false;
    return frame[25] == 0 || frame[25] == 1;
}

inline size_t buildAddbaRequest(uint8_t *out, size_t capacity,
                                const uint8_t *peer, const uint8_t *own,
                                const uint8_t *bssid, uint8_t token, uint8_t tid,
                                uint16_t window, uint16_t startSequence,
                                uint16_t sequence, bool offerAmsdu = false)
{
    if (out == nullptr || peer == nullptr || own == nullptr ||
        bssid == nullptr || capacity < kAddbaResponseLength || tid >= 8)
        return 0;

    ba_detail::writeActionPrefix(out, peer, own, bssid, sequence, token, 0);
    const uint16_t parameters =
        ba_detail::blockAckParameters(offerAmsdu, tid, window);
    ba_detail::storeLe16(out + 27, parameters);
    ba_detail::storeLe16(out + 31,
                         ba_detail::sequenceField(startSequence));
    return kAddbaResponseLength;
}

struct AddbaAnswer {
    uint8_t token;
    uint8_t tid;
    uint16_t status;
    uint16_t window;
    bool immediate;
    bool amsdu;
};

inline bool parseAddbaAnswer(const uint8_t *frame, size_t length,
                             const uint8_t *own, AddbaAnswer *out)
{
    if (frame == nullptr || own == nullptr || out == nullptr)
        return false;
    if (length < kAddbaResponseLength || frame[0] != 0xd0)
        return false;
    if (!ba_detail::sameMac(frame + 4, own) || frame[24] != 3 ||
        frame[25] != 1)
        return false;

    out->token = frame[26];
    out->status = ba_detail::loadLe16(frame + 27);
    const uint16_t parameters = ba_detail::loadLe16(frame + 29);
    out->tid = static_cast<uint8_t>((parameters >> 2) & 15U);
    out->window = static_cast<uint16_t>(parameters >> 6);
    out->immediate = (parameters & 2U) != 0;
    out->amsdu = (parameters & 1U) != 0;
    return true;
}

inline bool parseDelba(const uint8_t *frame, size_t length, const uint8_t *own,
                       bool *peerWasSender, uint8_t *tid)
{
    if (frame == nullptr || own == nullptr || peerWasSender == nullptr ||
        tid == nullptr)
        return false;
    if (length < 28 || frame[0] != 0xd0)
        return false;
    if (!ba_detail::sameMac(frame + 4, own) || frame[24] != 3 ||
        frame[25] != 2)
        return false;

    const uint16_t parameters = ba_detail::loadLe16(frame + 26);
    *peerWasSender = (parameters & (1U << 11)) != 0;
    *tid = static_cast<uint8_t>(parameters >> 12);
    return true;
}

inline size_t buildQosData(const uint8_t *in, size_t length, uint8_t tid,
                           uint16_t sequence, uint8_t *out, size_t capacity)
{
    if (in == nullptr || out == nullptr || length < 24 || in[0] != 0x08)
        return 0;
    if (capacity < (length + 2))
        return 0;

    for (size_t index = 0; index < 24; ++index)
        out[index] = in[index];
    out[0] = 0x88;
    ba_detail::storeLe16(out + 22, ba_detail::sequenceField(sequence));
    out[24] = tid & 7U;
    out[25] = 0;
    for (size_t index = 0; index < (length - 24); ++index)
        out[26 + index] = in[24 + index];
    return length + 2;
}

constexpr size_t kDelbaLength = 30;

inline size_t buildDelba(uint8_t *out, size_t capacity, const uint8_t *peer,
                         const uint8_t *own, const uint8_t *bssid, uint8_t tid,
                         bool weOriginated, uint16_t reason, uint16_t sequence)
{
    if (out == nullptr || peer == nullptr || own == nullptr ||
        bssid == nullptr || capacity < kDelbaLength || tid >= 8)
        return 0;

    memset(out, 0, kDelbaLength);
    out[0] = 0xd0;
    ba_detail::copyMac(out + 4, peer);
    ba_detail::copyMac(out + 10, own);
    ba_detail::copyMac(out + 16, bssid);
    ba_detail::storeLe16(out + 22, ba_detail::sequenceField(sequence));
    out[24] = 3;
    out[25] = 2;

    const uint16_t parameters = static_cast<uint16_t>(
        (weOriginated ? (1U << 11) : 0U) |
        (static_cast<unsigned>(tid) << 12));
    ba_detail::storeLe16(out + 26, parameters);
    ba_detail::storeLe16(out + 28, reason);
    return kDelbaLength;
}

inline int reclaimStatusSlot(int tail, int freed, int n, uint8_t headerIndex)
{
    if (n <= 0 || freed <= 0 || freed > n || tail < 0 || tail >= n)
        return -1;

    for (int offset = freed - 1; offset >= 0; --offset) {
        const int slot = (tail + offset) % n;
        if (static_cast<uint8_t>(slot) == headerIndex)
            return slot;
    }
    return -1;
}

inline bool isDelbaFrame(const uint8_t *frame, size_t length)
{
    if (frame == nullptr || length != kDelbaLength)
        return false;
    return frame[0] == 0xd0 && frame[24] == 3 && frame[25] == 2;
}

constexpr uint16_t kAddbaDeclined = 37;

inline size_t buildAddbaResponse(uint8_t *out, size_t capacity,
                                 const AddbaRequest &request,
                                 const uint8_t *own, uint16_t sequence,
                                 uint16_t status = 0, bool allowAmsdu = false)
{
    if (out == nullptr || own == nullptr || capacity < kAddbaResponseLength)
        return 0;

    ba_detail::writeActionPrefix(out, request.peer, own, request.bssid,
                                 sequence, request.token, 1);
    ba_detail::storeLe16(out + 27, status);
    const bool accepted =
        status == 0 && allowAmsdu && request.amsdu;
    ba_detail::storeLe16(out + 29,
                         ba_detail::blockAckParameters(
                             accepted, request.tid, request.window));
    return kAddbaResponseLength;
}

constexpr uint64_t kBaFilterCheckUS = 1000000;
constexpr uint32_t kBaFilterBusyFrames = 16;
constexpr uint32_t kBaFilterQuietFrames = 8;
constexpr uint32_t kBaFilterQuietChecks = 3;

struct BaFilterState {
    uint64_t lastCheckUS;
    uint32_t lastFrames;
    uint32_t quietChecks;
    bool off;
};

inline bool noteBaFilterTraffic(BaFilterState &state, uint64_t nowUS,
                                uint32_t frames)
{
    if (state.lastCheckUS == 0) {
        state.lastCheckUS = nowUS;
        state.lastFrames = frames;
        return false;
    }
    if ((nowUS - state.lastCheckUS) < kBaFilterCheckUS)
        return false;

    const uint32_t delta = frames - state.lastFrames;
    state.lastCheckUS = nowUS;
    state.lastFrames = frames;

    enum Phase { OnQuiet, OnBusy, OffBusy, OffCalming, OffRecover };
    Phase phase;
    if (!state.off) {
        phase = delta < kBaFilterBusyFrames ? OnQuiet : OnBusy;
    } else if (delta >= kBaFilterQuietFrames) {
        phase = OffBusy;
    } else if (state.quietChecks + 1 < kBaFilterQuietChecks) {
        phase = OffCalming;
    } else {
        phase = OffRecover;
    }

    switch (phase) {
    case OnQuiet:
        state.quietChecks = 0;
        return false;
    case OnBusy:
        state.quietChecks = 0;
        state.off = true;
        return true;
    case OffBusy:
        state.quietChecks = 0;
        return false;
    case OffCalming:
        ++state.quietChecks;
        return false;
    case OffRecover:
        ++state.quietChecks;
        state.quietChecks = 0;
        state.off = false;
        return true;
    }
    return false;
}

constexpr uint32_t kBaTxBulkFrames = 200;
constexpr uint32_t kBaTxQuietFrames = 40;
constexpr uint32_t kBaTxQuietChecks = 2;

struct BaTxBulkState {
    uint64_t lastCheckUS;
    uint32_t lastFrames;
    uint32_t quietChecks;
    bool bulk;
};

inline bool noteBaTxTraffic(BaTxBulkState &state, uint64_t nowUS,
                            uint32_t frames, bool fastEntry = false)
{
    constexpr uint64_t fastEntryUS = kBaFilterCheckUS / 4;
    const bool quickStart = fastEntry && !state.bulk;
    const uint64_t sampleUS = quickStart ? fastEntryUS : kBaFilterCheckUS;
    const uint32_t entryFrames =
        quickStart ? (kBaTxBulkFrames / 4) : kBaTxBulkFrames;

    if (state.lastCheckUS == 0) {
        state.lastCheckUS = nowUS;
        state.lastFrames = frames;
        return false;
    }
    if ((nowUS - state.lastCheckUS) < sampleUS)
        return false;

    const uint32_t delta = frames - state.lastFrames;
    state.lastCheckUS = nowUS;
    state.lastFrames = frames;

    enum Phase { SmallQuiet, SmallBulk, BulkBusy, BulkCalming, BulkRecover };
    Phase phase;
    if (!state.bulk) {
        phase = delta < entryFrames ? SmallQuiet : SmallBulk;
    } else if (delta >= kBaTxQuietFrames) {
        phase = BulkBusy;
    } else if (state.quietChecks + 1 < kBaTxQuietChecks) {
        phase = BulkCalming;
    } else {
        phase = BulkRecover;
    }

    switch (phase) {
    case SmallQuiet:
        state.quietChecks = 0;
        return false;
    case SmallBulk:
        state.quietChecks = 0;
        state.bulk = true;
        return true;
    case BulkBusy:
        state.quietChecks = 0;
        return false;
    case BulkCalming:
        ++state.quietChecks;
        return false;
    case BulkRecover:
        ++state.quietChecks;
        state.quietChecks = 0;
        state.bulk = false;
        return true;
    }
    return false;
}

struct RxSequenceCounts {
    uint32_t frames;
    uint32_t fresh;
    uint32_t repeats;
    uint32_t retryBit;
    uint32_t retryBitFresh;
    uint32_t duplicatesDropped;
    uint32_t aggregates;
    uint32_t ampduFrames;
    uint32_t noQos;
    uint64_t allBytes;
    uint64_t freshBytes;
};

struct RxSequenceTracker {
    static constexpr unsigned kTids = 8;
    static constexpr unsigned kSequences = 4096;

    uint8_t seen[kTids][kSequences / 8];
    bool toggleKnown;
    bool lastToggle;
    RxSequenceCounts counts;

    bool note(unsigned tid, uint16_t sequence, bool retry, size_t length)
    {
        counts.allBytes += length;
        ++counts.frames;
        if (retry)
            ++counts.retryBit;

        if (tid >= kTids)
            tid = 0;
        sequence &= (kSequences - 1);

        const uint8_t bit = static_cast<uint8_t>(1U << (sequence & 7U));
        uint8_t &entry = seen[tid][sequence >> 3];
        if ((entry & bit) != 0) {
            ++counts.repeats;
            return false;
        }

        entry |= bit;
        const unsigned halfTurn =
            (sequence + kSequences / 2) & (kSequences - 1);
        seen[tid][halfTurn >> 3] &=
            static_cast<uint8_t>(~(1U << (halfTurn & 7U)));

        ++counts.fresh;
        counts.freshBytes += length;
        if (retry)
            ++counts.retryBitFresh;
        return true;
    }

    void noteAmpdu(bool toggle)
    {
        ++counts.ampduFrames;
        const bool firstToggle = !toggleKnown;
        const bool changed = toggle != lastToggle;
        if (firstToggle || changed)
            ++counts.aggregates;
        toggleKnown = true;
        lastToggle = toggle;
    }
};

}  // namespace AWDL
