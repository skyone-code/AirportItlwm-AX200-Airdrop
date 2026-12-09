// Passive AWDL observation: frame classification, counters and compact traces.
// Nothing here admits a peer, changes a schedule or transmits.

#pragma once

#include <AWDL/AWDLDataFrame.hpp>

namespace AWDL {

struct ObservedCounts {
    uint32_t selfEchoes;
    uint32_t actionToUs;
    uint32_t actionMentions;
    uint32_t dataMulticast;
    uint32_t dataToUs;
    uint32_t dataToOther;
    uint32_t dataMDNS;
    uint32_t dataEchoReply;
    uint32_t dataNeighbor;
    uint32_t dataSolicit;
};

struct AckCounts {
    uint32_t acked[7];
    uint32_t failed[7];
    uint32_t retries[7];
    uint32_t lastFailure[7];
};

inline void recordAck(AckCounts &counts, int index, unsigned status,
                      unsigned retries)
{
    if (static_cast<unsigned>(index) > 6u)
        return;

    counts.retries[index] += retries;
    const bool ok = status == 1u;
    uint32_t &counter = ok ? counts.acked[index] : counts.failed[index];
    ++counter;
    if (!ok)
        counts.lastFailure[index] = status;
}

inline bool sameAddress(const uint8_t *left, const uint8_t *right)
{
    const uint8_t *cursor = left;
    const uint8_t *end = left + 6;
    while (cursor < end) {
        if (*cursor != *right)
            return false;
        ++cursor;
        ++right;
    }
    return true;
}

inline bool knownAddress(const uint8_t *address)
{
    uint8_t pooled = 0;
    const uint8_t *end = address + 6;
    for (const uint8_t *cursor = address; cursor < end; ++cursor)
        pooled |= *cursor;
    return pooled != 0;
}

inline bool containsAddress(const uint8_t *bytes, size_t length,
                            const uint8_t *address)
{
    if (length < 6)
        return false;
    const uint8_t *cursor = bytes;
    const uint8_t *end = bytes + length - 5;
    while (cursor <= end) {
        if (sameAddress(cursor, address))
            return true;
        ++cursor;
    }
    return false;
}

struct AirCounts {
    uint32_t ackToAWDL;
    uint32_t ackToHardware;
    uint32_t unicastToUs;
    uint32_t unicastToUsRetried;
    uint32_t ackToForeign;
    uint32_t unicastToForeign;
    uint32_t unicastToForeignRetried;
    uint32_t typesToUs[64];
};

inline const uint8_t *foreignAddress()
{
    static const uint8_t address[6] = {0x02, 0x77, 0x88, 0x99, 0xaa, 0xbb};
    return address;
}

namespace observation_detail {

enum AirRecipient {
    RecipientOwn,
    RecipientHardware,
    RecipientForeign,
    RecipientOther,
};

inline AirRecipient recipientOf(const uint8_t *frame, const uint8_t *own,
                                const uint8_t *hardware)
{
    const uint8_t *receiver = frame + 4;
    if (sameAddress(receiver, own))
        return RecipientOwn;
    if (sameAddress(receiver, hardware))
        return RecipientHardware;
    if (sameAddress(receiver, foreignAddress()))
        return RecipientForeign;
    return RecipientOther;
}

inline uint8_t clampU8(unsigned value)
{
    return static_cast<uint8_t>(value > 255u ? 255u : value);
}

inline uint16_t clampU16(uint32_t value)
{
    return static_cast<uint16_t>(value > 65535u ? 65535u : value);
}

inline uint32_t clampU32(uint64_t value)
{
    return static_cast<uint32_t>(value > 0xffffffffULL ? 0xffffffffULL : value);
}

inline uint8_t flagByte(bool a, bool b, bool c)
{
    return static_cast<uint8_t>((a ? 1 : 0) | (b ? 2 : 0) | (c ? 4 : 0));
}

}  // namespace observation_detail

inline void observeAir(AirCounts &counts, const uint8_t *frame, size_t length,
                       const uint8_t *own, const uint8_t *hardware)
{
    if (!frame || !own || !hardware || length < 10 || !knownAddress(own))
        return;

    if (frame[0] == 0xd4) {
        switch (observation_detail::recipientOf(frame, own, hardware)) {
        case observation_detail::RecipientOwn:
            ++counts.ackToAWDL;
            break;
        case observation_detail::RecipientHardware:
            ++counts.ackToHardware;
            break;
        case observation_detail::RecipientForeign:
            ++counts.ackToForeign;
            break;
        case observation_detail::RecipientOther:
            break;
        }
        return;
    }

    if (length < 24 || (frame[0] & 0x0c) == 4)
        return;

    const bool retried = (frame[1] & 0x08) != 0;

    if (observation_detail::recipientOf(frame, own, hardware) ==
        observation_detail::RecipientForeign) {
        ++counts.unicastToForeign;
        if (retried)
            ++counts.unicastToForeignRetried;
        return;
    }

    if (!sameAddress(frame + 4, own))
        return;

    ++counts.unicastToUs;
    ++counts.typesToUs[(frame[0] >> 2) & 63];
    if (retried)
        ++counts.unicastToUsRetried;
}

struct PeerProbe {
    uint8_t address[6];
    uint32_t acked;
    uint32_t tries;
    int rssi;
};

inline void recordPeerProbe(PeerProbe *table, unsigned capacity,
                            unsigned &count, const uint8_t *address, bool acked,
                            int rssi)
{
    PeerProbe *slot = table;
    PeerProbe *last = table + count;
    while (slot < last && !sameAddress(slot->address, address))
        ++slot;

    if (slot == last) {
        if (count == capacity)
            return;
        for (unsigned byte = 0; byte < 6; ++byte)
            slot->address[byte] = address[byte];
        slot->acked = 0;
        slot->tries = 0;
        ++count;
    }

    ++slot->tries;
    if (acked)
        ++slot->acked;
    slot->rssi = rssi;
}

namespace observation_detail {

inline bool tlvAt(const uint8_t *frame, size_t length, size_t offset,
                  uint8_t &type, const uint8_t *&value, size_t &bytes)
{
    if (offset + 3 > length)
        return false;
    const size_t body =
        static_cast<size_t>(frame[offset + 1]) |
        (static_cast<size_t>(frame[offset + 2]) << 8);
    if (body > (length - offset - 3))
        return false;
    type = frame[offset];
    value = frame + offset + 3;
    bytes = body;
    return true;
}

inline uint32_t digestBytes(uint32_t hash, const uint8_t *bytes, size_t length)
{
    const uint8_t *cursor = bytes;
    const uint8_t *end = bytes + length;
    for (; cursor < end; ++cursor) {
        hash ^= *cursor;
        hash *= 16777619U;
    }
    return hash;
}

}  // namespace observation_detail

inline void countActionTLVs(uint32_t *counts, const uint8_t *frame,
                            size_t length)
{
    if (!counts || !frame || length < 40)
        return;

    size_t offset = 40;
    uint8_t type = 0;
    const uint8_t *value = nullptr;
    size_t body = 0;
    while (observation_detail::tlvAt(frame, length, offset, type, value, body)) {
        ++counts[type];
        offset += 3 + body;
    }
}

inline unsigned digestActionTLVs(const uint8_t *frame, size_t length,
                                 uint8_t type, uint32_t *digest,
                                 uint32_t *bytes)
{
    if (!frame || !digest || !bytes || length < 40)
        return 0;

    struct Accum {
        unsigned found = 0;
        uint32_t total = 0;
        uint32_t hash = 2166136261U;
    } acc;

    size_t offset = 40;
    uint8_t currentType = 0;
    const uint8_t *value = nullptr;
    size_t body = 0;
    while (observation_detail::tlvAt(frame, length, offset, currentType, value,
                                    body)) {
        if (currentType == type) {
            ++acc.found;
            acc.total += static_cast<uint32_t>(body);
            acc.hash = observation_detail::digestBytes(acc.hash, value, body);
        }
        offset += 3 + body;
    }

    *digest = acc.found ? acc.hash : 0;
    *bytes = acc.total;
    return acc.found;
}

struct TlvChange {
    uint32_t ms;
    uint8_t fromPeer;
    uint8_t count;
    uint16_t bytes;
    uint32_t digest;
};

struct TlvChangeLog {
    TlvChange entries[96];
    uint32_t total;
    uint32_t lastDigest[2];

    void note(uint32_t ms, bool fromPeer, unsigned count, uint32_t bytes,
              uint32_t digest)
    {
        const unsigned side = fromPeer ? 1 : 0;
        if (total != 0 && digest == lastDigest[side])
            return;

        lastDigest[side] = digest;
        TlvChange &entry = entries[total % 96];
        entry.ms = ms;
        entry.fromPeer = static_cast<uint8_t>(side);
        entry.count = observation_detail::clampU8(count);
        entry.bytes = observation_detail::clampU16(bytes);
        entry.digest = digest;
        ++total;
    }
};

struct ServiceSnapshot {
    uint32_t ms;
    uint8_t fromPeer;
    uint8_t count;
    uint16_t length;
    uint8_t bytes[480];
};

struct ServiceSnapshotLog {
    static constexpr unsigned kEntries = 32;

    ServiceSnapshot entries[kEntries];
    uint32_t total;
    uint32_t lastDigest[2];
    bool dirty;

    void note(uint32_t ms, bool fromPeer, const uint8_t *frame, size_t length)
    {
        uint32_t digest = 0;
        uint32_t bytes = 0;
        const unsigned count =
            digestActionTLVs(frame, length, 2, &digest, &bytes);
        const unsigned side = fromPeer ? 1 : 0;
        if (count == 0 || digest == lastDigest[side])
            return;

        lastDigest[side] = digest;
        ServiceSnapshot &entry = entries[total % kEntries];
        entry.ms = ms;
        entry.fromPeer = static_cast<uint8_t>(side);
        entry.count = observation_detail::clampU8(count);

        size_t written = 0;
        size_t offset = 40;
        uint8_t currentType = 0;
        const uint8_t *value = nullptr;
        size_t body = 0;
        while (observation_detail::tlvAt(frame, length, offset, currentType,
                                         value, body)) {
            if (currentType == 2 && (written + 2) <= sizeof(entry.bytes)) {
                entry.bytes[written++] = static_cast<uint8_t>(body);
                entry.bytes[written++] = static_cast<uint8_t>(body >> 8);
                for (size_t index = 0;
                     index < body && written < sizeof(entry.bytes); ++index)
                    entry.bytes[written++] = value[index];
            }
            offset += 3 + body;
        }

        entry.length = static_cast<uint16_t>(written);
        ++total;
        dirty = true;
    }
};

inline bool observeAction(ObservedCounts &counts, const uint8_t *frame,
                          size_t length, const uint8_t *own)
{
    if (!frame || !own || length < 24 || !knownAddress(own))
        return false;

    const bool echo = sameAddress(frame + 10, own);
    const bool addressed = sameAddress(frame + 4, own);
    const bool mentions = containsAddress(frame + 24, length - 24, own);

    if (echo) {
        ++counts.selfEchoes;
        return false;
    }
    if (addressed)
        ++counts.actionToUs;
    if (!mentions)
        return false;

    ++counts.actionMentions;
    return true;
}

enum class DataSkip : uint8_t {
    None,
    Chained,
    FrameType,
    Bssid,
    Llc,
    Other,
};

struct DataSkipCounts {
    uint32_t chained;
    uint32_t frameType;
    uint32_t bssid;
    uint32_t llc;
    uint32_t other;
    uint32_t retried;
    uint32_t outerHeader;
    uint32_t skippedLengths[16];
    uint32_t parsedLengths[16];
};

inline unsigned dataLengthBin(size_t length)
{
    const size_t bin = length / 128;
    return bin > 15 ? 15U : static_cast<unsigned>(bin);
}

inline DataSkip dataSkipReason(const uint8_t *frame, size_t captured,
                               bool chained, ParseResult parsed)
{
    DataSkip result = DataSkip::Llc;

    if (chained) {
        result = DataSkip::Chained;
    } else if (parsed != ParseResult::NotAWDL || !frame || captured < 28) {
        result = DataSkip::None;
    } else if (frame[0] != 0x08 && frame[0] != 0x88) {
        result = DataSkip::FrameType;
    } else {
        const uint8_t bssid[6] = {0, 0x25, 0, 0xff, 0x94, 0x73};
        bool bssidMatch = true;
        for (unsigned index = 0; index < 6; ++index) {
            if (frame[16 + index] != bssid[index]) {
                bssidMatch = false;
                break;
            }
        }
        if (!bssidMatch)
            result = DataSkip::Bssid;
    }
    return result;
}

inline void noteDataSkip(DataSkipCounts &counts, DataSkip reason,
                         const uint8_t *frame, size_t totalLength)
{
    uint32_t *bucket = nullptr;
    switch (reason) {
    case DataSkip::Chained:
        bucket = &counts.chained;
        break;
    case DataSkip::FrameType:
        bucket = &counts.frameType;
        break;
    case DataSkip::Bssid:
        bucket = &counts.bssid;
        break;
    case DataSkip::Llc:
        bucket = &counts.llc;
        break;
    case DataSkip::Other:
        bucket = &counts.other;
        break;
    case DataSkip::None:
        return;
    }
    ++*bucket;

    if ((frame[1] & 0x08) != 0)
        ++counts.retried;
    ++counts.skippedLengths[dataLengthBin(totalLength)];
}

struct PeerSlots {
    uint8_t channel6;
    uint8_t channel149;
    uint8_t channel44;
    uint8_t channel36;
    uint8_t off;
    uint8_t other;

    // The raw table, so the histogram can be checked against what the peer actually sent.
    // Written from the same bytes the buckets above are counted from: same length gate
    // (length >= 40, body >= 6 + 2*count, count <= 16), fixed 32 bytes, no pointer walk.
    uint8_t count;
    uint8_t head[6];        // [count-1][format][0][3][0xff][0xff]
    uint8_t raw[32];        // count pairs of (first, second)
};

// The slot table is [count][format][0][3][0xff][0xff] followed by count pairs of
// (flags, channel); with format 1 the channel is the second byte, with format 3 the
// first one carries the channel and the second the operating class. The older reader
// walked a fixed 16 entries and took the flags byte, which made the published histogram
// report the flags word as a channel (that is where "ch149 2, other 14" came from).
inline unsigned peerSlotCount(const uint8_t *frame, size_t length)
{
    if (!frame || length < 40)
        return 0;
    size_t offset = 40;
    uint8_t type = 0;
    const uint8_t *value = nullptr;
    size_t body = 0;
    while (observation_detail::tlvAt(frame, length, offset, type, value, body)) {
        if (type == 18) {
            const unsigned count = static_cast<unsigned>(value[0]) + 1;
            if (value[1] != 1 && value[1] != 3)
                return 0;
            if (body < 6 + 2 * count)
                return 0;
            return count <= 16 ? count : 0;
        }
        offset += 3 + body;
    }
    return 0;
}

inline bool peerSlotsFromAction(const uint8_t *frame, size_t length,
                                PeerSlots *out)
{
    if (!frame || !out || length < 40)
        return false;

    size_t offset = 40;
    uint8_t type = 0;
    const uint8_t *value = nullptr;
    size_t body = 0;
    while (observation_detail::tlvAt(frame, length, offset, type, value, body)) {
        if (type == 18) {
            const unsigned count = static_cast<unsigned>(value[0]) + 1;
            if (value[1] != 1 && value[1] != 3)
                return false;
            if (count == 0 || count > 16 || body < 6 + 2 * count)
                return false;

            uint8_t buckets[6] = {0, 0, 0, 0, 0, 0};
            const uint8_t *slotBytes = value + 6;
            // Snapshot of the 6 header bytes and the up-to-16 pairs, same bounds as the buckets.
            for (unsigned head = 0; head < 6; ++head)
                out->head[head] = value[head];
            out->count = static_cast<uint8_t>(count);
            for (unsigned index = 0; index < 32; ++index)
                out->raw[index] = static_cast<uint8_t>(index < 2 * count ? slotBytes[index] : 0);
            for (unsigned index = 0; index < count; ++index) {
                const uint8_t first = slotBytes[2 * index];
                const uint8_t second = slotBytes[2 * index + 1];
                if (first == 0xff && second == 0xff) {
                    ++buckets[5];          // entry not in use, announced as ff ff
                    continue;
                }
                const uint8_t channel = value[1] == 1 ? second : first;
                switch (channel) {
                case 6:
                    ++buckets[0];
                    break;
                case 149:
                    ++buckets[1];
                    break;
                case 44:
                    ++buckets[2];
                    break;
                case 36:
                    ++buckets[3];
                    break;
                case 0:
                    ++buckets[4];
                    break;
                default:
                    ++buckets[5];
                    break;
                }
            }
            out->channel6 = buckets[0];
            out->channel149 = buckets[1];
            out->channel44 = buckets[2];
            out->channel36 = buckets[3];
            out->off = buckets[4];
            out->other = buckets[5];
            return true;
        }
        offset += 3 + body;
    }
    return false;
}

inline unsigned flightBin(uint64_t us)
{
    const uint32_t limits[9] = {250, 500, 1000, 2000, 5000,
                                10000, 20000, 50000, 100000};
    for (unsigned index = 0; index < 9; ++index) {
        if (us < limits[index])
            return index;
    }
    return 9;
}

inline unsigned depthBin(unsigned depth)
{
    unsigned bin = 0;
    while (depth != 0 && bin < 8) {
        depth >>= 1;
        ++bin;
    }
    return bin;
}

struct RxRateEntry {
    uint32_t rate;
    uint32_t count;
};

inline void noteRxRate(RxRateEntry *table, unsigned capacity, uint32_t rate,
                       uint32_t &overflow)
{
    unsigned slot = 0;
    for (; slot < capacity; ++slot) {
        if (table[slot].count != 0 && table[slot].rate == rate) {
            ++table[slot].count;
            return;
        }
    }
    for (slot = 0; slot < capacity; ++slot) {
        if (table[slot].count == 0) {
            table[slot].rate = rate;
            table[slot].count = 1;
            return;
        }
    }
    ++overflow;
}

inline unsigned airBin(uint32_t us)
{
    const uint32_t limits[7] = {100, 200, 400, 800, 1600, 3200, 6400};
    for (unsigned index = 0; index < 7; ++index) {
        if (us < limits[index])
            return index;
    }
    return 7;
}

struct TxServiceStats {
    uint32_t gapBins[10];
    uint32_t airBins[8];
    uint64_t gapSumUS;
    uint64_t gapAirSumUS;
    uint64_t airSumUS;
    uint32_t frames;
    uint32_t gapFrames;
    uint32_t failureFrames;
    uint32_t failureRts;
    uint32_t btKills;
    uint32_t framesWithRetries;
    uint64_t lastDoneUS;
    bool lastBusy;
    RxRateEntry rates[8];
    uint32_t rateOverflow;
    uint32_t lastRxAll;
    uint32_t lastRxPeer;
    uint32_t slowGaps;
    uint32_t slowRxAll;
    uint32_t slowRxPeer;
    uint32_t slowWithPeer;
    uint32_t fastGaps;
    uint32_t fastRxAll;
    uint32_t fastRxPeer;
    uint32_t fastWithPeer;

private:
    void applyFailureBatch(uint8_t failedFrames, uint8_t failedRts,
                           uint8_t btKill)
    {
        failureFrames += failedFrames;
        failureRts += failedRts;
        btKills += btKill;
        if (failedFrames != 0)
            ++framesWithRetries;
    }

    void applyGap(uint64_t gap, uint32_t airUS, uint32_t heardAll,
                  uint32_t heardPeer)
    {
        ++gapBins[flightBin(gap)];
        gapSumUS += gap;
        gapAirSumUS += airUS;
        ++gapFrames;

        if (gap >= 500) {
            ++slowGaps;
            slowRxAll += heardAll;
            slowRxPeer += heardPeer;
            if (heardPeer != 0)
                ++slowWithPeer;
        } else {
            ++fastGaps;
            fastRxAll += heardAll;
            fastRxPeer += heardPeer;
            if (heardPeer != 0)
                ++fastWithPeer;
        }
    }

public:
    void note(uint64_t nowUS, bool stillWaiting, uint32_t airUS,
              uint8_t failedFrames, uint8_t failedRts, uint8_t btKill,
              uint32_t rate, uint32_t rxAll = 0, uint32_t rxPeer = 0)
    {
        const uint32_t heardAll = rxAll - lastRxAll;
        const uint32_t heardPeer = rxPeer - lastRxPeer;
        lastRxAll = rxAll;
        lastRxPeer = rxPeer;

        ++frames;
        ++airBins[airBin(airUS)];
        airSumUS += airUS;
        applyFailureBatch(failedFrames, failedRts, btKill);

        if (lastBusy && lastDoneUS != 0 && nowUS >= lastDoneUS)
            applyGap(nowUS - lastDoneUS, airUS, heardAll, heardPeer);

        noteRxRate(rates, 8, rate, rateOverflow);
        lastDoneUS = nowUS;
        lastBusy = stillWaiting;
    }
};

struct TxTraceEntry {
    uint32_t doneUS;
    uint32_t flightUS;
    uint16_t airUS;
    uint8_t flags;
    uint8_t inFlight;
};

struct TxTrace {
    static constexpr unsigned kEntries = 4096;
    static constexpr unsigned kPeerTimes = 4096;

    uint32_t count;
    uint32_t peerCount;
    TxTraceEntry entries[kEntries];
    uint32_t peerUS[kPeerTimes];

    bool full() const { return count >= kEntries; }

    void noteCompletion(uint64_t nowUS, uint64_t submitUS, bool waiting,
                        bool acked, bool wide, uint32_t airUS,
                        unsigned inFlight)
    {
        if (full() || (count == 0 && !waiting))
            return;

        TxTraceEntry &entry = entries[count++];
        entry.doneUS = static_cast<uint32_t>(nowUS);
        const uint64_t flight =
            nowUS >= submitUS ? (nowUS - submitUS) : 0;
        entry.flightUS = observation_detail::clampU32(flight);
        entry.airUS = observation_detail::clampU16(airUS);
        entry.flags = observation_detail::flagByte(waiting, acked, wide);
        entry.inFlight = observation_detail::clampU8(inFlight);
    }

    void notePeerFrame(uint64_t nowUS)
    {
        if (count == 0 || full() || peerCount >= kPeerTimes)
            return;
        peerUS[peerCount++] = static_cast<uint32_t>(nowUS);
    }
};

struct BaTraceEntry {
    uint32_t doneUS;
    uint32_t wirelessTime;
    uint32_t rate;
    uint16_t sent;
    uint16_t acked;
    uint8_t retries;
    uint8_t queuedBefore;
    uint8_t queuedAfter;
    uint8_t flags;
};

struct BaTrace {
    static constexpr unsigned kEntries = 4096;

    uint32_t count;
    BaTraceEntry entries[kEntries];

    bool full() const { return count >= kEntries; }

    void note(uint64_t nowUS, uint32_t wirelessTime, uint32_t rate,
              unsigned sent, unsigned acked, unsigned retries,
              unsigned queuedBefore, unsigned queuedAfter, uint32_t flags)
    {
        if (full())
            return;

        BaTraceEntry &entry = entries[count++];
        entry.doneUS = static_cast<uint32_t>(nowUS);
        entry.wirelessTime = wirelessTime;
        entry.rate = rate;
        entry.sent = observation_detail::clampU16(sent);
        entry.acked = observation_detail::clampU16(acked);
        entry.retries = observation_detail::clampU8(retries);
        entry.queuedBefore = observation_detail::clampU8(queuedBefore);
        entry.queuedAfter = observation_detail::clampU8(queuedAfter);
        entry.flags = static_cast<uint8_t>(flags);
    }
};

inline void observeData(ObservedCounts &counts, const DataFrameView &view,
                        const uint8_t *own)
{
    const bool known = own && knownAddress(own);

    if (known && sameAddress(view.source, own)) {
        ++counts.selfEchoes;
        return;
    }

    enum Dest { Mcast, ToUs, Other };
    Dest dest = Other;
    if ((*view.destination & 1) != 0)
        dest = Mcast;
    else if (known && sameAddress(view.destination, own))
        dest = ToUs;
    switch (dest) {
    case Mcast:
        ++counts.dataMulticast;
        break;
    case ToUs:
        ++counts.dataToUs;
        break;
    case Other:
        ++counts.dataToOther;
        break;
    }

    const bool mdns = view.ip.length >= 48 && view.ip.bytes[6] == 17 &&
                      view.ip.bytes[42] == (5353 >> 8) &&
                      view.ip.bytes[43] == (5353 & 255);
    if (mdns)
        ++counts.dataMDNS;

    if (view.ip.length >= 44 && view.ip.bytes[6] == 58) {
        switch (view.ip.bytes[40]) {
        case 129:
            ++counts.dataEchoReply;
            break;
        case 136:
            ++counts.dataNeighbor;
            break;
        case 135:
            ++counts.dataSolicit;
            break;
        default:
            break;
        }
    }
}

}  // namespace AWDL
