// Encoding and validation helpers for AWDL A-MSDU bursts.  Joining a burst is
// decided by the caller; this header only packs bytes and checks framing.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace AWDL {

constexpr size_t kAmsduSubHeader = 14;
constexpr size_t kAmsduQosHeader = 26;
constexpr size_t kAmsduFcs = 4;
constexpr size_t kAmsduBaselineMpdu = 3895;
// #154: Apple's own aggregator packs three sub-frames; two left a third of the payload on the
// wire as separate MPDUs at 1415 bytes. Every user of this constant sizes its arrays and loops from
// it, so the packing path, the validator and the RX side all move together.
constexpr unsigned kAmsduMaxSubframes = 3;

inline size_t amsduPad(size_t subframeLength)
{
    const size_t remainder = subframeLength & 3;
    return remainder == 0 ? 0 : (4 - remainder);
}

inline size_t amsduPayloadBytes(size_t frameLength)
{
    return frameLength <= 24 ? 0 : frameLength - 24;
}

inline bool amsduCandidate(const uint8_t *frame, size_t length)
{
    if (frame == nullptr || length <= 24 || frame[0] != 0x08)
        return false;
    if ((frame[1] & 0x03) != 0)
        return false;
    return (frame[4] & 1) == 0;
}

inline bool amsduSameHeader(const uint8_t *first, const uint8_t *next)
{
    if (first == nullptr || next == nullptr)
        return false;
    return memcmp(first + 4, next + 4, 18) == 0;
}

inline size_t amsduMpduLength(const size_t *lengths, unsigned count)
{
    size_t total = kAmsduQosHeader;
    for (unsigned index = 0; index < count; ++index) {
        const size_t payload = amsduPayloadBytes(lengths[index]);
        if (payload == 0)
            return 0;

        const size_t subframe = kAmsduSubHeader + payload;
        total += subframe;
        if (index + 1 < count)
            total += amsduPad(subframe);
    }
    return total + kAmsduFcs;
}

inline size_t amsduBodyLength(const size_t *lengths, unsigned count)
{
    const size_t whole = amsduMpduLength(lengths, count);
    if (whole == 0)
        return 0;
    return whole - kAmsduQosHeader - kAmsduFcs;
}

struct AmsduLimits {
    bool peerAgreed;
    uint32_t firmwareTids;
    uint32_t firmwareSize;
    size_t maxMpdu;
    size_t txBuffer;
};

namespace amsdu_detail {

inline bool firmwareEligible(const AmsduLimits &limits, uint8_t tid)
{
    if (!limits.peerAgreed)
        return false;
    if ((limits.firmwareTids & (1U << tid)) == 0)
        return false;
    return limits.firmwareSize != 0;
}

inline size_t minimumCeiling(const AmsduLimits &limits)
{
    size_t limit = limits.maxMpdu;
    const size_t bufferCeiling = limits.txBuffer + kAmsduFcs;
    if (bufferCeiling < limit)
        limit = bufferCeiling;
    const size_t firmwareCeiling =
        limits.firmwareSize + kAmsduQosHeader + kAmsduFcs;
    if (firmwareCeiling < limit)
        limit = firmwareCeiling;
    return limit;
}

// Validate one packed subframe at `offset`; returns the next offset, or a
// sentinel when the subframe is malformed.
inline size_t parseSubframe(const uint8_t *frame, size_t offset, size_t length)
{
    if ((length - offset) < kAmsduSubHeader)
        return static_cast<size_t>(-1);
    if (memcmp(frame + offset, frame + 4, 6) != 0 ||
        memcmp(frame + offset + 6, frame + 10, 6) != 0)
        return static_cast<size_t>(-1);

    const size_t body = static_cast<size_t>(frame[offset + 12]) << 8 |
                        frame[offset + 13];
    if (body == 0 || body > (length - offset - kAmsduSubHeader))
        return static_cast<size_t>(-1);

    size_t next = offset + kAmsduSubHeader + body;
    if (next < length) {
        next += amsduPad(kAmsduSubHeader + body);
        if (next >= length)
            return static_cast<size_t>(-1);
    }
    return next;
}

// Write the shared QoS data header for the burst.
inline void writeBurstHeader(uint8_t *out, const uint8_t *first,
                             uint16_t sequence, uint8_t tid)
{
    memcpy(out, first, 24);
    out[0] = 0x88;
    const uint16_t control = static_cast<uint16_t>((sequence & 0xfff) << 4);
    out[22] = static_cast<uint8_t>(control);
    out[23] = static_cast<uint8_t>(control >> 8);
    out[24] = static_cast<uint8_t>((tid & 7U) | 0x80U);
    out[25] = 0;
}

// Every frame must be a valid candidate and share the burst header.
inline bool validateFrameSet(const uint8_t *const *frames,
                             const size_t *lengths, unsigned count)
{
    for (unsigned index = 0; index < count; ++index) {
        if (!amsduCandidate(frames[index], lengths[index]))
            return false;
        if (!amsduSameHeader(frames[0], frames[index]))
            return false;
    }
    return true;
}

// Check a packed whole MPDU against the firmware body, peer MPDU and TX buffer.
inline bool withinLimits(const AmsduLimits &limits, size_t whole)
{
    const size_t body = whole - kAmsduQosHeader - kAmsduFcs;
    return body <= limits.firmwareSize && whole <= limits.maxMpdu &&
           (whole - kAmsduFcs) <= limits.txBuffer;
}

// Append one subframe (addresses, length, body) and its trailing padding.
inline size_t appendSubframe(uint8_t *out, size_t written,
                             const uint8_t *frame, size_t body, bool last)
{
    memcpy(out + written, frame + 4, 6);
    memcpy(out + written + 6, frame + 10, 6);
    out[written + 12] = static_cast<uint8_t>(body >> 8);
    out[written + 13] = static_cast<uint8_t>(body);
    memcpy(out + written + kAmsduSubHeader, frame + 24, body);
    written += kAmsduSubHeader + body;

    if (!last) {
        const size_t gap = amsduPad(kAmsduSubHeader + body);
        memset(out + written, 0, gap);
        written += gap;
    }
    return written;
}

}  // namespace amsdu_detail

inline bool amsduAllowed(const AmsduLimits &limits, uint8_t tid,
                         const size_t *lengths, unsigned count)
{
    if (count < 2 || count > kAmsduMaxSubframes || tid >= 8)
        return false;
    if (!amsdu_detail::firmwareEligible(limits, tid))
        return false;

    const size_t whole = amsduMpduLength(lengths, count);
    if (whole == 0)
        return false;
    return amsdu_detail::withinLimits(limits, whole);
}

inline size_t amsduRoomForNext(const AmsduLimits &limits, uint8_t tid,
                               const size_t *lengths, unsigned count)
{
    if (count < 1 || (count + 1) > kAmsduMaxSubframes || tid >= 8)
        return 0;
    if (!amsdu_detail::firmwareEligible(limits, tid))
        return 0;

    const size_t current = amsduMpduLength(lengths, count);
    if (current == 0)
        return 0;

    const size_t tail =
        kAmsduSubHeader + amsduPayloadBytes(lengths[count - 1]);
    const size_t occupied = current + amsduPad(tail) + kAmsduSubHeader;

    const size_t ceiling = amsdu_detail::minimumCeiling(limits);
    if (ceiling <= occupied)
        return 0;
    return (ceiling - occupied) + 24;
}

inline bool amsduWellFormed(const uint8_t *frame, size_t length,
                            unsigned maxSubframes)
{
    if (frame == nullptr || length < (kAmsduQosHeader + kAmsduSubHeader + 1))
        return false;
    if (frame[0] != 0x88 || (frame[1] & 0x03) != 0)
        return false;
    if ((frame[24] & 0x80) == 0 || (frame[4] & 1) != 0)
        return false;

    size_t cursor = kAmsduQosHeader;
    unsigned seen = 0;
    while (cursor < length) {
        ++seen;
        if (seen > maxSubframes)
            return false;

        const size_t next =
            amsdu_detail::parseSubframe(frame, cursor, length);
        if (next == static_cast<size_t>(-1))
            return false;
        cursor = next;
    }
    return cursor == length && seen >= 2;
}

inline size_t buildAmsdu(const uint8_t *const *frames, const size_t *lengths,
                         unsigned count, uint8_t tid, uint16_t sequence,
                         uint8_t *out, size_t capacity)
{
    if (frames == nullptr || lengths == nullptr || out == nullptr ||
        count < 1 || count > 8 || tid >= 8)
        return 0;

    if (!amsdu_detail::validateFrameSet(frames, lengths, count))
        return 0;

    const size_t whole = amsduMpduLength(lengths, count);
    if (whole == 0 || (whole - kAmsduFcs) > capacity)
        return 0;

    amsdu_detail::writeBurstHeader(out, frames[0], sequence, tid);

    size_t written = kAmsduQosHeader;
    for (unsigned index = 0; index < count; ++index) {
        const size_t body = lengths[index] - 24;
        written = amsdu_detail::appendSubframe(
            out, written, frames[index], body, index + 1 == count);
    }
    return written;
}

struct AmsduTlcState {
    bool known;
    uint32_t size;
    uint32_t tids;
    uint32_t updates;
};

constexpr uint32_t kTlcNotifRate = 1U << 0;
constexpr uint32_t kTlcNotifAmsdu = 1U << 1;

inline bool amsduTlcNote(AmsduTlcState &state, uint32_t flags,
                         uint32_t requestedSize, uint32_t requestedTids)
{
    if ((flags & kTlcNotifAmsdu) == 0)
        return false;

    state.known = true;
    state.size = requestedTids == 0 ? 0 : requestedSize;
    state.tids = state.size == 0 ? 0 : (requestedTids & 0xffU);
    ++state.updates;
    return true;
}

}  // namespace AWDL
