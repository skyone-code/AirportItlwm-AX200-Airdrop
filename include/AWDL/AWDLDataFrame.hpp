// Decode a single, nonaggregated AWDL IPv6 data frame and rebuild its Ethernet
// view. The decoder never admits a peer, owns a buffer or asks the radio to send.

#pragma once

#include <AWDL/AWDLDataPayload.hpp>

namespace AWDL {

struct DataFrameView {
    IPv6PayloadView ip;
    const uint8_t *source;
    const uint8_t *destination;
    uint16_t wifiSequence;
    uint8_t tid;
};

namespace data_frame_detail {

constexpr size_t kEthernetHeaderBytes = 14;
constexpr size_t kBaseFrameBytes = 24;
constexpr size_t kQosFrameBytes = 26;
constexpr size_t kFcsBytes = 4;
constexpr uint8_t kDataSubtype = 0x08;
constexpr uint8_t kQosDataSubtype = 0x88;

inline bool isAwdlDataSubtype(uint8_t subtype)
{
    switch (subtype) {
    case kDataSubtype:
    case kQosDataSubtype:
        return true;
    default:
        return false;
    }
}

inline bool isAwdlBssid(const uint8_t *address)
{
    uint8_t expected[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    const uint8_t *ref = expected;
    const uint8_t *end = ref + 6;
    while (ref < end) {
        if (*address != *ref)
            return false;
        ++address;
        ++ref;
    }
    return true;
}

inline bool anyNonzero(const uint8_t *bytes)
{
    const uint8_t *end = bytes + 6;
    while (bytes < end) {
        if (*bytes != 0)
            return true;
        ++bytes;
    }
    return false;
}

inline bool unsupportedFlags(const uint8_t *frame)
{
    return (frame[1] & 0xc7) || (frame[22] & 0x0f);
}

inline bool addressesMalformed(const uint8_t *frame)
{
    return !anyNonzero(frame + 10) || !anyNonzero(frame + 4) || (frame[10] & 1);
}

inline size_t headerSize(uint8_t subtype)
{
    return subtype == kQosDataSubtype ? kQosFrameBytes : kBaseFrameBytes;
}

inline bool qosProtected(uint8_t subtype, const uint8_t *frame)
{
    return subtype == kQosDataSubtype && (frame[24] & 0x80);
}

inline size_t minimumFrameLength(bool includesFCS)
{
    return includesFCS ? kBaseFrameBytes + kFcsBytes : kBaseFrameBytes;
}

inline size_t payloadLength(size_t captured, bool includesFCS)
{
    return captured - (includesFCS ? kFcsBytes : 0);
}

}  // namespace data_frame_detail

// The destination and source views must not overlap the destination buffer.
// On rejection, neither `output` nor `written` changes.
inline BuildResult copyDataEthernet(const DataFrameView &frame, uint8_t *output,
                                    size_t capacity, size_t *written)
{
    using namespace data_frame_detail;

    if (output == nullptr || written == nullptr || frame.source == nullptr ||
        frame.destination == nullptr)
        return BuildResult::Invalid;
    if (!validIPv6Payload(frame.ip.bytes, frame.ip.length))
        return BuildResult::Invalid;

    const size_t ipLen = frame.ip.length;
    const size_t ethLen = kEthernetHeaderBytes + ipLen;
    if (capacity < ethLen)
        return BuildResult::NoSpace;

    uint8_t *w = output;
    for (unsigned i = 0; i < 6; ++i)
        *w++ = frame.destination[i];
    for (unsigned i = 0; i < 6; ++i)
        *w++ = frame.source[i];
    *w++ = 0x86;
    *w++ = 0xdd;
    for (size_t i = 0; i < ipLen; ++i)
        *w++ = frame.ip.bytes[i];

    *written = ethLen;
    return BuildResult::Ready;
}

// The input starts after radiotap and ends before or after the FCS as stated
// by `includesFCS`. A Valid result is framing evidence only; peer admission is
// a separate decision.
inline ParseResult parseDataFrame(const uint8_t *frame, size_t captured,
                                  bool includesFCS, DataFrameView *output)
{
    using namespace data_frame_detail;

    if (frame == nullptr || output == nullptr)
        return ParseResult::Malformed;
    if (captured < minimumFrameLength(includesFCS))
        return ParseResult::Malformed;

    const size_t length = payloadLength(captured, includesFCS);
    if (!isAwdlDataSubtype(frame[0]))
        return ParseResult::NotAWDL;
    if (!isAwdlBssid(frame + 16))
        return ParseResult::NotAWDL;
    if (unsupportedFlags(frame))
        return ParseResult::Unsupported;
    if (addressesMalformed(frame))
        return ParseResult::Malformed;

    const size_t headerBytes = headerSize(frame[0]);
    if (length < headerBytes)
        return ParseResult::Malformed;
    if (qosProtected(frame[0], frame))
        return ParseResult::Unsupported;

    IPv6PayloadView ip{};
    const ParseResult result = parseIPv6DataPayload(frame + headerBytes, length - headerBytes, &ip);
    if (result != ParseResult::Valid)
        return result;

    output->ip = ip;
    output->source = frame + 10;
    output->destination = frame + 4;
    output->wifiSequence = uint16_t(read16(frame + 22) >> 4);
    output->tid = uint8_t((frame[0] & 0x80) ? (frame[24] & 0x0f) : 0);
    return ParseResult::Valid;
}

}  // namespace AWDL
