// LLC/AWDL/IPv6 payload encode and decode. The functions own no queue and
// never deliver a packet; they only turn validated bytes into wire framing or
// expose a borrowed view of already-framed bytes.

#pragma once

#include <AWDL/AWDLFrameBuilder.hpp>
#include <AWDLTargets.hpp>

namespace AWDL {

// `minExtension` and `presence` are the two bytes immediately following the
// AWDL LLC header. macOS writes them per frame, so the decoder reports them
// without applying a policy of its own.
struct IPv6PayloadView {
    const uint8_t *bytes;
    size_t length;
    uint16_t sequence;
    uint8_t minExtension, presence;
    bool rfc1042;
};

namespace ipv6_payload_detail {

constexpr size_t kFixedHeaderBytes = 40;
constexpr size_t kMaximumPayloadBytes = 1500;
constexpr size_t kLlCPrefixBytes = 16;
constexpr size_t kOuterHeaderBytes = 8;

inline bool isIpv6Packet(const uint8_t *packet, size_t bytes)
{
    if (packet == nullptr)
        return false;
    if ((packet[0] >> 4) != 6)
        return false;
    if (bytes < kFixedHeaderBytes || bytes > kMaximumPayloadBytes)
        return false;
    const size_t declared = (size_t(packet[4]) << 8) | size_t(packet[5]);
    return declared == bytes - kFixedHeaderBytes;
}

inline bool hasOuterHeader(const uint8_t *frame, size_t bytes)
{
    if (frame == nullptr || bytes < kOuterHeaderBytes)
        return false;
    uint8_t expected[6] = {0xaa, 0xaa, 3, 0, 0, 0};
    for (size_t i = 0; i < 6; ++i) {
        if (frame[i] != expected[i])
            return false;
    }
    return true;
}

inline bool hasInnerLlC(const uint8_t *frame)
{
    uint8_t expected[8] = {0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0};
    for (size_t i = 0; i < 8; ++i) {
        if (frame[i] != expected[i])
            return false;
    }
    return true;
}

}  // namespace ipv6_payload_detail

inline bool validIPv6Payload(const uint8_t *payload, size_t length)
{
    return ipv6_payload_detail::isIpv6Packet(payload, length);
}

// The destination must not overlap the source. A rejected call leaves both the
// destination and `written` untouched. The returned bytes exclude the 802.11
// header and FCS.
inline BuildResult buildIPv6DataPayload(const uint8_t *ip, size_t length,
                                        uint16_t sequence, uint8_t *output,
                                        size_t available, size_t *written)
{
    using namespace ipv6_payload_detail;

    if (output == nullptr || written == nullptr)
        return BuildResult::Invalid;
    if (!isIpv6Packet(ip, length))
        return BuildResult::Invalid;
    if (available < length + kLlCPrefixBytes)
        return BuildResult::NoSpace;

    // Non-const stack descriptor; the wire bytes themselves are locked.
    struct PrefixSlot {
        size_t offset;
        uint8_t value;
    };
    PrefixSlot slots[kLlCPrefixBytes] = {
        {0, 0xaa}, {1, 0xaa}, {2, 3}, {3, 0},
        {4, 0x17}, {5, 0xf2}, {6, 8}, {7, 0},
        {8, 3}, {9, 4}, {10, 0}, {11, 0},
        {12, 0}, {13, 0}, {14, 0x86}, {15, 0xdd}
    };
    uint8_t prefix[kLlCPrefixBytes];
    for (size_t i = 0; i < kLlCPrefixBytes; ++i)
        prefix[slots[i].offset] = slots[i].value;

    uint8_t *cursor = output;
    for (size_t i = 0; i < kLlCPrefixBytes; ++i)
        *cursor++ = prefix[i];
    write16(output + 10, sequence);

    const uint8_t *src = ip;
    uint8_t *dst = cursor;
    for (size_t i = 0; i < length; ++i)
        *dst++ = *src++;

    *written = static_cast<size_t>(dst - output);
    return BuildResult::Ready;
}

// Some peers wrap the AWDL prefix in an extra empty-OUI LLC header. It is
// recognized only when the big-endian length covers the rest of the frame
// exactly; otherwise the caller must decide what the bytes mean.
inline bool hasOuterDataHeader(const uint8_t *frame, size_t length)
{
    return ipv6_payload_detail::hasOuterHeader(frame, length);
}

inline ParseResult parseIPv6DataPayload(const uint8_t *frame, size_t length,
                                        IPv6PayloadView *output)
{
    using namespace ipv6_payload_detail;

    if (frame == nullptr || output == nullptr || length < kLlCPrefixBytes)
        return ParseResult::Malformed;

#if defined(ITL_AWDL_LLW)
    if (hasOuterHeader(frame, length) && frame[6] == 0x86 && frame[7] == 0xdd) {
        if (!isIpv6Packet(frame + 8, length - 8))
            return ParseResult::Malformed;
        IPv6PayloadView plain{};
        plain.bytes = frame + 8;
        plain.length = length - 8;
        plain.rfc1042 = true;
        *output = plain;
        return ParseResult::Valid;
    }
#endif

    enum Stage { peelOuter, checkLlc, checkType, checkPayload, commitView };
    Stage stage = peelOuter;
    const uint8_t *cursor = frame;
    size_t remaining = length;

    while (stage != commitView) {
        switch (stage) {
        case peelOuter:
            if (hasOuterHeader(cursor, remaining)) {
                const size_t declared = (size_t(cursor[6]) << 8) | size_t(cursor[7]);
                if (declared != remaining - kOuterHeaderBytes)
                    return ParseResult::Unsupported;
                cursor += kOuterHeaderBytes;
                remaining -= kOuterHeaderBytes;
                if (remaining < kLlCPrefixBytes)
                    return ParseResult::Malformed;
            }
            stage = checkLlc;
            break;
        case checkLlc:
            if (!hasInnerLlC(cursor))
                return ParseResult::NotAWDL;
            stage = checkType;
            break;
        case checkType: {
            const bool reservedClear = read16(cursor + 12) == 0;
            const bool typeOk = cursor[14] == 0x86 && cursor[15] == 0xdd;
            if (!reservedClear || !typeOk)
                return ParseResult::Unsupported;
            stage = checkPayload;
            break;
        }
        case checkPayload:
            if (!isIpv6Packet(cursor + kLlCPrefixBytes, remaining - kLlCPrefixBytes))
                return ParseResult::Malformed;
            stage = commitView;
            break;
        default:
            stage = commitView;
            break;
        }
    }

    IPv6PayloadView view{};
    view.bytes = cursor + kLlCPrefixBytes;
    view.length = remaining - kLlCPrefixBytes;
    view.sequence = read16(cursor + 10);
    view.minExtension = cursor[8];
    view.presence = cursor[9];
    view.rfc1042 = false;
    *output = view;
    return ParseResult::Valid;
}

}  // namespace AWDL
