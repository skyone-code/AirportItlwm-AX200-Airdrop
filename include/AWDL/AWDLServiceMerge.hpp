// Keeps a per-peer view of service records so that gaps in the TLV 2 spread
// can be filled before an action frame reaches IO80211Family.  Read-only.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace AWDL {

constexpr size_t kActionTlvStart = 40;
constexpr size_t kServiceMergeFrameMax = 1500;

namespace svc_detail {

// Body length encoded in the TLV header's two little-endian length bytes.
inline size_t bodyLength(const uint8_t *p)
{
    return static_cast<size_t>(p[1]) |
           (static_cast<size_t>(p[2]) << 8);
}

// Walk every TLV in `frame`; the visitor receives type, pointer, whole span
// and body length, and returns false to stop early.  Returns false when a
// header does not fit inside the frame.
template <class Visit>
inline bool walkTlvs(const uint8_t *frame, size_t length, Visit visit)
{
    size_t left = length - kActionTlvStart;
    const uint8_t *p = frame + kActionTlvStart;
    while (left >= 3) {
        const size_t body = bodyLength(p);
        if (body > left - 3)
            return false;
        const size_t span = 3 + body;
        if (!visit(p, span, body))
            return true;
        p += span;
        left -= span;
    }
    return true;
}

}  // namespace svc_detail

inline bool readServiceUpdateIndicator(const uint8_t *frame, size_t length,
                                       uint16_t *sui)
{
    if (frame == nullptr || sui == nullptr || length < kActionTlvStart)
        return false;

    bool found = false;
    const bool parsed = svc_detail::walkTlvs(
        frame, length, [&](const uint8_t *p, size_t, size_t body) {
            if (p[0] == 6 && body >= 5) {
                *sui = static_cast<uint16_t>(p[6] | (p[7] << 8));
                found = true;
                return false;
            }
            return true;
        });
    return parsed && found;
}

struct PeerServiceCache {
    static constexpr size_t kBytes = 1536;
    static constexpr unsigned kRecordsMax = 48;

    uint8_t peer[6];
    uint16_t sui;
    bool valid;
    unsigned records;
    size_t used;
    uint16_t offsets[kRecordsMax];
    uint16_t lengths[kRecordsMax];
    uint8_t bytes[kBytes];
    uint32_t resets;
    uint32_t overflow;

    void clear()
    {
        valid = false;
        records = 0;
        used = 0;
    }

    // True when an identical record has already been stored.
    bool holds(const uint8_t *tlv, size_t length) const
    {
        unsigned i = 0;
        while (i < records) {
            if (recordMatches(i, tlv, length))
                return true;
            ++i;
        }
        return false;
    }

    bool recordMatches(unsigned i, const uint8_t *tlv, size_t n) const
    {
        return lengths[i] == n &&
               memcmp(bytes + offsets[i], tlv, n) == 0;
    }

    bool peerMatches(const uint8_t *from) const
    {
        return memcmp(peer, from, 6) == 0;
    }

    void adoptPeer(const uint8_t *from, uint16_t frameSui)
    {
        if (valid)
            ++resets;
        clear();
        memcpy(peer, from, 6);
        sui = frameSui;
        valid = true;
    }

    void storeRecord(const uint8_t *p, size_t span)
    {
        if (records >= kRecordsMax || used + span > kBytes) {
            ++overflow;
            return;
        }
        offsets[records] = static_cast<uint16_t>(used);
        lengths[records] = static_cast<uint16_t>(span);
        memcpy(bytes + used, p, span);
        used += span;
        ++records;
    }

    void note(const uint8_t *from, const uint8_t *frame, size_t length)
    {
        uint16_t frameSui = 0;
        if (from == nullptr ||
            !readServiceUpdateIndicator(frame, length, &frameSui))
            return;

        if (!valid || !peerMatches(from) || frameSui != sui)
            adoptPeer(from, frameSui);

        const bool parsed = svc_detail::walkTlvs(
            frame, length, [&](const uint8_t *p, size_t span, size_t) {
                if (p[0] == 2 && !holds(p, span))
                    storeRecord(p, span);
                return true;
            });
        if (!parsed)
            return;
    }

    void markSeen(const uint8_t *p, size_t span, unsigned &present,
                  bool *seen) const
    {
        if (p[0] != 2)
            return;
        ++present;
        for (unsigned i = 0; i < records; ++i) {
            if (recordMatches(i, p, span))
                seen[i] = true;
        }
    }

    unsigned collectMissing(const bool *seen, size_t &extra) const
    {
        unsigned missing = 0;
        extra = 0;
        for (unsigned i = 0; i < records; ++i) {
            if (!seen[i]) {
                extra += lengths[i];
                ++missing;
            }
        }
        return missing;
    }

    size_t appendMissing(uint8_t *out, size_t at, const bool *seen) const
    {
        for (unsigned i = 0; i < records; ++i) {
            if (!seen[i]) {
                memcpy(out + at, bytes + offsets[i], lengths[i]);
                at += lengths[i];
            }
        }
        return at;
    }

    size_t merge(const uint8_t *from, const uint8_t *frame, size_t length,
                 uint8_t *out, size_t capacity, unsigned *added) const
    {
        if (added != nullptr)
            *added = 0;

        uint16_t frameSui = 0;
        if (!valid || from == nullptr || out == nullptr || !peerMatches(from))
            return 0;
        if (!readServiceUpdateIndicator(frame, length, &frameSui) ||
            frameSui != sui)
            return 0;

        size_t left = length - kActionTlvStart;
        const uint8_t *p = frame + kActionTlvStart;
        unsigned present = 0;
        bool seen[kRecordsMax] = {};

        while (left >= 3) {
            const size_t body = svc_detail::bodyLength(p);
            if (body > left - 3)
                return 0;
            const size_t span = 3 + body;
            markSeen(p, span, present, seen);
            p += span;
            left -= span;
        }

        if (left != 0)
            return 0;

        size_t extra = 0;
        const unsigned missing = collectMissing(seen, extra);

        if (missing == 0 || present + missing > 96 || length + extra > capacity)
            return 0;

        memcpy(out, frame, length);
        const size_t at = appendMissing(out, length, seen);

        if (added != nullptr)
            *added = missing;
        return at;
    }
};

}  // namespace AWDL
