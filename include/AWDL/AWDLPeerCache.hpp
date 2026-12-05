// IO80211 peer-cache participation: request caching for peers that actually
// carry AWDL data, and turn cache-control requests into chip indications.
// Every entry point runs on the driver work loop.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace AWDL {

// One peer AWDL unicast data flows with: its address and the times of the last unicast data received from it and
// sent to it (driver uptime, microseconds; 0 = none). IO80211 uncaches a peer once its own per-peer times are all
// older than its timeout, and our RX/TX never pass through the code that stamps them, so these times are handed to
// IO80211 by the AWDL interface (AirportItlwmV2.cpp). A peer is asked for as soon as either time exists: a real Mac
// caches the device on its first unicast packet, before any firmware station exists for it.
struct DataPeer {
    uint8_t addr[6];
    uint64_t rxUS;
    uint64_t txUS;
};

inline unsigned addDataPeer(DataPeer *out, unsigned n, unsigned max, const uint8_t *addr, uint64_t rxUS,
                            uint64_t txUS)
{
    for (unsigned i = 0; i < n; ++i) {
        if (memcmp(out[i].addr, addr, 6) != 0)
            continue;
        if (rxUS > out[i].rxUS)
            out[i].rxUS = rxUS;
        if (txUS > out[i].txUS)
            out[i].txUS = txUS;
        return n;
    }
    if (n >= max)
        return n;
    memcpy(out[n].addr, addr, 6);
    out[n].rxUS = rxUS;
    out[n].txUS = txUS;
    return n + 1;
}

// Data moved to or from the peer within `withinUS` of `nowUS`. A time in the future is not data: it can only come
// from a clock change, and treating it as recent would keep a dead peer cached for as long as the clock is ahead.
inline bool recentData(uint64_t rxUS, uint64_t txUS, uint64_t nowUS, uint64_t withinUS)
{
    const uint64_t last = rxUS > txUS ? rxUS : txUS;
    return last != 0 && last <= nowUS && nowUS - last <= withinUS;
}

struct PeerCacheRequests {
    static constexpr unsigned kPeers = 12;
    static constexpr unsigned kIndications = 16;
    static constexpr uint64_t kAskIntervalUS = 1000000;
    static constexpr uint32_t kOpAdd = 0;
    static constexpr uint32_t kOpAddIndication = 1;
    static constexpr uint32_t kOpDelete = 2;
    static constexpr uint32_t kOpDeleteIndication = 3;
    // A cached peer's capabilities or channel sequence changed. Broadcom completes it like an add, with
    // indication 1; refusing it made macOS repeat the whole cache exchange for a peer that had just changed.
    static constexpr uint32_t kOpUpdate = 6;
    // IO80211P2PDataPathManager::getCardCapableMaxPeerCacheSize forces any answer of 9 or more to 8.
    static constexpr unsigned kIO80211MaxPeers = 8;

    struct Peer {
        uint8_t mac[6];
        bool used;
        bool cached;
        uint64_t askedUS;
        uint64_t rxGivenUS;   // activity times last handed to IO80211, 0 = never
        uint64_t txGivenUS;
    };

    struct Indication {
        uint8_t mac[6];
        uint32_t opcode;
        uint32_t version;
    };

    Peer peers[kPeers];
    Indication ring[kIndications];
    uint32_t head;
    uint32_t tail;
    uint32_t asks;
    uint32_t alreadyCached;
    uint32_t dropped;
    uint32_t posted;
    uint32_t forgotten;
    uint32_t rxGiven;
    uint32_t txGiven;

    static bool same(const uint8_t *left, const uint8_t *right)
    {
        return memcmp(left, right, 6) == 0;
    }

    // Multicast bit set, or the all-zero address: not a unicast peer.
    static bool macIgnorable(const uint8_t *mac)
    {
        const uint8_t first = mac[0];
        if ((first & 1) != 0)
            return true;
        return (first | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0;
    }

    static bool macPresent(const uint8_t *mac, const uint8_t (*list)[6],
                          unsigned count)
    {
        for (unsigned i = 0; i < count; ++i) {
            if (same(mac, list[i]))
                return true;
        }
        return false;
    }

    Peer *find(const uint8_t *mac)
    {
        for (unsigned i = 0; i < kPeers; ++i) {
            Peer &candidate = peers[i];
            if (candidate.used && same(candidate.mac, mac))
                return &candidate;
        }
        return nullptr;
    }

    Peer *acquireFree()
    {
        for (unsigned i = 0; i < kPeers; ++i) {
            if (!peers[i].used)
                return &peers[i];
        }
        return nullptr;
    }

    void seedPeer(Peer &candidate, const uint8_t *mac)
    {
        memcpy(candidate.mac, mac, 6);
        candidate.used = true;
        candidate.cached = false;
        candidate.askedUS = 0;
        candidate.rxGivenUS = 0;
        candidate.txGivenUS = 0;
    }

    Peer *resolvePeer(const uint8_t *mac)
    {
        Peer *peer = find(mac);
        if (peer != nullptr)
            return peer;
        peer = acquireFree();
        if (peer != nullptr)
            seedPeer(*peer, mac);
        return peer;
    }

    bool dueEligible(const Peer &candidate, uint64_t nowUS,
                     unsigned produced, unsigned max) const
    {
        if (candidate.cached)
            return false;
        if (candidate.askedUS != 0 &&
            nowUS - candidate.askedUS < kAskIntervalUS)
            return false;
        return produced < max;
    }

    void recordAsk(Peer &candidate, const uint8_t *mac,
                   uint8_t (*out)[6], unsigned produced, uint64_t nowUS)
    {
        candidate.askedUS = nowUS != 0 ? nowUS : 1;
        memcpy(out[produced], mac, 6);
        ++asks;
    }

    unsigned due(const DataPeer *dataPeers, unsigned count, uint64_t nowUS,
                 uint8_t (*out)[6], unsigned max)
    {
        // Sessions without current data flow drop out of this bookkeeping;
        // IO80211 still owns the actual cache decision.
        for (unsigned i = 0; i < kPeers; ++i) {
            Peer &candidate = peers[i];
            if (!candidate.used)
                continue;
            bool present = false;
            for (unsigned j = 0; j < count && !present; ++j)
                present = same(candidate.mac, dataPeers[j].addr);
            if (!present) {
                candidate.used = false;
                ++forgotten;
            }
        }

        unsigned produced = 0;
        for (unsigned i = 0; i < count; ++i) {
            const uint8_t *mac = dataPeers[i].addr;
            if (macIgnorable(mac))
                continue;

            Peer *peer = resolvePeer(mac);
            if (peer == nullptr)
                continue;
            if (!dueEligible(*peer, nowUS, produced, max))
                continue;

            recordAsk(*peer, mac, out, produced, nowUS);
            ++produced;
        }
        return produced;
    }

    // The times still to hand IO80211 for this peer: each only when it is newer than what was given before, so a
    // second ask in the same second does not repeat the same two values. False when there is nothing new to give,
    // which is the common case: IO80211's own packet path stamps the peer far more often than air data moves here.
    bool activity(const DataPeer &data, uint64_t *rxUS, uint64_t *txUS)
    {
        Peer *peer = find(data.addr);
        if (peer == nullptr)
            return false;
        bool any = false;
        if (data.rxUS != 0 && data.rxUS > peer->rxGivenUS) {
            peer->rxGivenUS = data.rxUS;
            if (rxUS != nullptr)
                *rxUS = data.rxUS;
            ++rxGiven;
            any = true;
        }
        if (data.txUS != 0 && data.txUS > peer->txGivenUS) {
            peer->txGivenUS = data.txUS;
            if (txUS != nullptr)
                *txUS = data.txUS;
            ++txGiven;
            any = true;
        }
        return any;
    }

    void answered(const uint8_t *mac, unsigned already)
    {
        Peer *peer = find(mac);
        if (peer != nullptr && already != 0) {
            peer->cached = true;
            ++alreadyCached;
        }
    }

    bool full() const
    {
        return head - tail >= kIndications;
    }

    static uint32_t indicationOpcode(uint32_t opcode)
    {
        return opcode == kOpDelete ? kOpDeleteIndication : kOpAddIndication;
    }

    bool requested(uint32_t opcode, uint32_t version, const uint8_t *mac)
    {
        if (mac == nullptr || (opcode != kOpAdd && opcode != kOpDelete && opcode != kOpUpdate))
            return false;

        if (full()) {
            ++dropped;
            return false;
        }

        Indication &slot = ring[head % kIndications];
        memcpy(slot.mac, mac, 6);
        slot.opcode = indicationOpcode(opcode);
        slot.version = version;
        ++head;
        return true;
    }

    static void applyIndication(Peer &candidate, uint32_t opcode)
    {
        candidate.cached = opcode == kOpAddIndication;
        if (!candidate.cached)
            candidate.askedUS = 0;
    }

    bool next(Indication *out)
    {
        if (out == nullptr || head == tail)
            return false;

        *out = ring[tail % kIndications];
        ++tail;

        Peer *peer = find(out->mac);
        if (peer != nullptr)
            applyIndication(*peer, out->opcode);

        ++posted;
        return true;
    }

    static constexpr size_t kControlBytes = 0x1d0;

    static void control(const Indication &indication,
                        uint8_t (&buffer)[kControlBytes])
    {
        memset(buffer, 0, sizeof(buffer));
        memcpy(buffer, &indication.version, 4);
        memcpy(buffer + 4, &indication.opcode, 4);
        memcpy(buffer + 8, indication.mac, 6);
    }
};

}  // namespace AWDL
