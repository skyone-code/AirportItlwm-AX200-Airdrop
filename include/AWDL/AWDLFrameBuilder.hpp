// Builds local AWDL action frames in memory. No radio submission, no schedule,
// no FCS. The caller owns the schedule, the sync prefix and the static TLVs.

#pragma once

#include <AWDL/AWDLFrameParser.hpp>

namespace AWDL {

enum class BuildResult { Invalid, NoSpace, Ready };

struct LocalFrame {
    uint8_t source[6];
    uint8_t receiver[6];
    uint8_t subtype;
    uint16_t sequence;
    uint32_t phyTime;
    uint32_t targetTime;
    const uint8_t *sync;
    size_t syncLength;
    const uint8_t *staticTLVs;
    size_t staticLength;
};

inline void write16(uint8_t *p, uint16_t v)
{
    p[0] = uint8_t(v);
    p[1] = uint8_t(v >> 8);
}

inline void write32(uint8_t *p, uint32_t v)
{
    for (size_t byte = 0; byte < 4; ++byte)
        p[byte] = uint8_t(v >> (8 * byte));
}

namespace frame_builder_detail {

constexpr size_t kActionHeaderBytes = 40;
constexpr size_t kSyncTlvHeaderBytes = 3;
constexpr size_t kBodyOffset = 43;
constexpr size_t kProbeBytes = 40;
constexpr size_t kMaxSequence = 4095;
constexpr size_t kMinSyncBytes = 27;
constexpr size_t kMaxSyncBytes = 255;
constexpr size_t kMaxStaticBytes = 1828;

inline bool anySet(const uint8_t *bytes, size_t count)
{
    const uint8_t *p = bytes;
    size_t left = count;
    while (left > 0) {
        if (*p != 0)
            return true;
        ++p;
        --left;
    }
    return false;
}

inline bool addrIsUnicast(const uint8_t *address)
{
    return (address[0] & 0x01) == 0;
}

inline void copySix(uint8_t *dst, const uint8_t *src)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    uint8_t *end = dst + 6;
    while (d < end) {
        *d++ = *s++;
    }
}

inline void fillZero(uint8_t *buf, size_t len)
{
    uint8_t *p = buf;
    uint8_t *end = buf + len;
    while (p < end)
        *p++ = 0;
}

inline void emitActionHeader(uint8_t *output, const uint8_t *receiver,
                             const uint8_t *source, uint16_t sequence,
                             uint8_t subtype, uint32_t firstTime,
                             uint32_t secondTime)
{
    uint8_t bssid[6];
    bssid[0] = 0x00;
    bssid[1] = 0x25;
    bssid[2] = 0x00;
    bssid[3] = 0xff;
    bssid[4] = 0x94;
    bssid[5] = 0x73;

    output[0] = 0xd0;
    uint8_t *dstR = output + 4;
    uint8_t *dstS = output + 10;
    uint8_t *dstB = output + 16;
    const uint8_t *srcR = receiver;
    const uint8_t *srcS = source;
    const uint8_t *srcB = bssid;
    uint8_t *end = dstR + 6;
    while (dstR < end) {
        *dstR++ = *srcR++;
        *dstS++ = *srcS++;
        *dstB++ = *srcB++;
    }
    write16(output + 22, sequence);
    output[24] = 0x7f;
    output[26] = 0x17;
    output[27] = 0xf2;
    output[28] = 8;
    output[29] = 0x10;
    output[30] = subtype;
    write32(output + 32, firstTime);
    write32(output + 36, secondTime);
}

inline bool staticStreamUsable(const uint8_t *tlvs, size_t length)
{
    size_t cursor = 0;
    while (cursor < length) {
        if (length - cursor < kSyncTlvHeaderBytes)
            return false;
        const size_t body = size_t(read16(tlvs + cursor + 1));
        if (tlvs[cursor] == 4 || body > length - cursor - kSyncTlvHeaderBytes)
            return false;
        cursor += kSyncTlvHeaderBytes + body;
    }
    return true;
}

}  // namespace frame_builder_detail

// The channel a sync frame actually goes out on, written into its sync TLV (4) as tx and master channel, the way a
// Broadcom card's channel-6 copies say 6/6 (frame parity audit, fix 2). Only for a frame from buildLocalFrame.
inline bool setSyncFrameChannel(uint8_t *frame, size_t length, uint8_t channel)
{
    if (!frame || !channel || length < 47 || frame[0] != 0xd0 || frame[24] != 0x7f || frame[40] != 4 ||
        size_t(frame[41] | (frame[42] << 8)) < 4)
        return false;
    frame[43] = channel;
    frame[46] = channel;
    return true;
}

// The phy TX time, stamped when the frame is handed to the card rather than when it was built, so it no longer
// always equals the target time (frame parity audit, fix 3).
inline bool setSyncFramePhyTime(uint8_t *frame, size_t length, uint32_t phyTime)
{
    if (!frame || length < 40 || frame[0] != 0xd0 || frame[24] != 0x7f)
        return false;
    write32(frame + 32, phyTime);
    return true;
}

// One header-only vendor action for a descriptor/firmware transport probe.
// It carries no sync schedule, identity TLV or service; a successful radio
// completion does not make it an AWDL peer.
inline BuildResult buildTransportProbe(const uint8_t *source, uint32_t time,
                                       uint8_t *output, size_t available,
                                       size_t *written)
{
    using namespace frame_builder_detail;

    const void *pointers[3] = {source, output, written};
    for (int k = 0; k < 3; ++k) {
        if (!pointers[k])
            return BuildResult::Invalid;
    }

    uint8_t localSource[6];
    copySix(localSource, source);
    if (!anySet(localSource, 6) || !addrIsUnicast(localSource))
        return BuildResult::Invalid;
    if (available < kProbeBytes)
        return BuildResult::NoSpace;

    fillZero(output, kProbeBytes);
    uint8_t broadcast[6];
    broadcast[0] = broadcast[1] = broadcast[2] = 0xff;
    broadcast[3] = broadcast[4] = broadcast[5] = 0xff;
    emitActionHeader(output, broadcast, localSource, 0, 3, time, time);

    *written = kProbeBytes;
    return BuildResult::Ready;
}

// Validation happens before the first write. `available` is checked after the
// frame shape and static TLV stream are known to be valid.
inline BuildResult buildLocalFrame(const LocalFrame &frame, uint8_t *output,
                                   size_t available, size_t *written)
{
    using namespace frame_builder_detail;

    const bool sourceSet = anySet(frame.source, 6);
    const bool receiverSet = anySet(frame.receiver, 6);
    const bool checks[12] = {
        sourceSet,
        receiverSet,
        addrIsUnicast(frame.source),
        frame.sequence <= kMaxSequence,
        frame.subtype == 0 || frame.subtype == 3,
        frame.sync != nullptr,
        frame.syncLength >= kMinSyncBytes,
        frame.syncLength <= kMaxSyncBytes,
        frame.staticLength <= kMaxStaticBytes,
        frame.staticLength == 0 || frame.staticTLVs != nullptr,
        output != nullptr,
        written != nullptr,
    };
    for (int k = 0; k < 12; ++k) {
        if (!checks[k])
            return BuildResult::Invalid;
    }

    if (!staticStreamUsable(frame.staticTLVs, frame.staticLength))
        return BuildResult::Invalid;

    const size_t syncBytes = frame.syncLength;
    const size_t staticBytes = frame.staticLength;
    const size_t required = kBodyOffset + syncBytes + staticBytes;
    if (available < required)
        return BuildResult::NoSpace;

    fillZero(output, required);

    emitActionHeader(output, frame.receiver, frame.source,
                     uint16_t(frame.sequence << 4), frame.subtype,
                     frame.phyTime, frame.targetTime);
    output[40] = 4;
    write16(output + 41, uint16_t(syncBytes));

    const uint8_t *srcSync = frame.sync;
    uint8_t *outSync = output + kBodyOffset;
    size_t left = syncBytes;
    while (left > 0) {
        *outSync++ = *srcSync++;
        --left;
    }
    const uint8_t *srcStatic = frame.staticTLVs;
    left = staticBytes;
    while (left > 0) {
        *outSync++ = *srcStatic++;
        --left;
    }

    *written = required;
    return BuildResult::Ready;
}

}  // namespace AWDL
