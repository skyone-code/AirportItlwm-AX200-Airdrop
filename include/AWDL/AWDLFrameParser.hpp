// Allocation-free decode of AWDL action frames. It reads bytes only: no state,
// no queue and no transmit path are touched.

#pragma once

#include <stddef.h>
#include <stdint.h>

namespace AWDL {

enum class ParseResult { NotAWDL, Malformed, Unsupported, Valid };

struct ActionFrame {
    uint8_t subtype;
    uint32_t phyTxTime;
    uint32_t targetTxTime;
    bool hasSync;
    uint8_t nextChannel;
    uint8_t masterChannel;
    uint16_t txDownCounter;
    uint16_t awPeriod;
    uint16_t afPeriod;
    uint16_t remainingAW;
    uint8_t masterAddress[6];
};

inline uint16_t read16(const uint8_t *bytes)
{
    const uint16_t low = static_cast<uint16_t>(bytes[0]);
    const uint16_t high = static_cast<uint16_t>(bytes[1]) << 8;
    return static_cast<uint16_t>(low | high);
}

inline uint32_t read32(const uint8_t *bytes)
{
    return static_cast<uint32_t>(bytes[0]) |
           (static_cast<uint32_t>(bytes[1]) << 8) |
           (static_cast<uint32_t>(bytes[2]) << 16) |
           (static_cast<uint32_t>(bytes[3]) << 24);
}

namespace frame_parser_detail {

constexpr size_t kMacHeaderBytes = 24;
constexpr size_t kActionHeaderBytes = 40;
constexpr size_t kTlvHeaderBytes = 3;
constexpr size_t kMinimumSyncBytes = 27;

inline bool hasAwdlBssid(const uint8_t *frame)
{
    uint8_t expected[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    const uint8_t *current = frame + 16;
    for (unsigned i = 0; i < 6; ++i, ++current) {
        if (*current != expected[i])
            return false;
    }
    return true;
}

inline bool hasAwdlActionPrefix(const uint8_t *frame)
{
    uint8_t expected[5] = {0x7f, 0, 0x17, 0xf2, 8};
    for (unsigned i = 0; i < 5; ++i) {
        if (frame[24 + i] != expected[i])
            return false;
    }
    return true;
}

inline void decodeSyncPrefix(const uint8_t *value, ActionFrame *decoded)
{
    decoded->txDownCounter = read16(value + 1);
    decoded->awPeriod = read16(value + 5);
    decoded->afPeriod = read16(value + 7);
    decoded->remainingAW = read16(value + 15);
    decoded->nextChannel = value[0];
    decoded->masterChannel = value[3];
    for (unsigned i = 0; i < 6; ++i)
        decoded->masterAddress[i] = value[21 + i];
    decoded->hasSync = true;
}

}  // namespace frame_parser_detail

// `frame` is a contiguous management frame without radiotap or FCS. Every
// failure returns with `output` untouched.
inline ParseResult parseAction(const uint8_t *frame, size_t length, ActionFrame *output)
{
    using namespace frame_parser_detail;

    if (frame == nullptr || output == nullptr || length < 29 ||
        frame[0] != 0xd0)
        return ParseResult::NotAWDL;
    if (!hasAwdlBssid(frame) || !hasAwdlActionPrefix(frame))
        return ParseResult::NotAWDL;

    // Protected and HT-control frames use another layout; these bytes must not
    // be decoded as a plain management header.
    if ((frame[1] & 0xc7) || (frame[22] & 0x0f))
        return ParseResult::Unsupported;
    if (length < kActionHeaderBytes)
        return ParseResult::Malformed;
    if (frame[29] != 0x10 || (frame[30] != 0 && frame[30] != 3))
        return ParseResult::Unsupported;

    ActionFrame decoded{};
    decoded.subtype = frame[30];
    decoded.phyTxTime = read32(frame + 32);
    decoded.targetTxTime = read32(frame + 36);

    size_t cursor = kActionHeaderBytes;
    while (cursor < length) {
        if (length - cursor < kTlvHeaderBytes)
            return ParseResult::Malformed;

        const uint8_t type = frame[cursor];
        const size_t body = size_t(read16(frame + cursor + 1));
        cursor += kTlvHeaderBytes;
        if (body > length - cursor)
            return ParseResult::Malformed;

        switch (type) {
        case 4:
            if (body < kMinimumSyncBytes || decoded.hasSync)
                return ParseResult::Malformed;
            decodeSyncPrefix(frame + cursor, &decoded);
            break;
        default:
            break;
        }
        cursor += body;
    }

    *output = decoded;
    return ParseResult::Valid;
}

// Some listeners append zero bytes after the final TLV. They look like empty
// type-0 TLVs and make the frame Malformed. This helper shortens the frame only
// when the original does not parse, every byte after the last non-empty TLV is
// zero, and the shortened frame does parse. Otherwise it returns `length`.
inline size_t trimZeroPadding(const uint8_t *frame, size_t length)
{
    ActionFrame scratch{};
    if (frame == nullptr || length <= 40 ||
        parseAction(frame, length, &scratch) != ParseResult::Malformed)
        return length;

    size_t cursor = 40;
    size_t lastEnd = 40;
    while (length - cursor >= 3) {
        const size_t body = size_t(read16(frame + cursor + 1));
        if (body > length - cursor - 3)
            break;
        const bool emptyTypeZero = frame[cursor] == 0 && body == 0;
        if (!emptyTypeZero)
            lastEnd = cursor + 3 + body;
        cursor += 3 + body;
    }

    if (lastEnd == 40)
        return length;
    for (size_t i = lastEnd; i < length; ++i) {
        if (frame[i] != 0)
            return length;
    }
    return parseAction(frame, lastEnd, &scratch) == ParseResult::Valid
        ? lastEnd : length;
}

// Captured frames may end with an FCS. The caller states the format; no
// heuristic is used to strip bytes from a malformed payload.
inline ParseResult parseCapturedAction(const uint8_t *frame, size_t capturedLength,
                                       bool includesFCS, ActionFrame *output,
                                       size_t *frameLength)
{
    if (includesFCS && capturedLength < 4)
        return ParseResult::Malformed;

    const size_t payloadLength =
        capturedLength - (includesFCS ? 4 : 0);
    const ParseResult result = parseAction(frame, payloadLength, output);
    if (result == ParseResult::Valid && frameLength != nullptr)
        *frameLength = payloadLength;
    return result;
}

}  // namespace AWDL
