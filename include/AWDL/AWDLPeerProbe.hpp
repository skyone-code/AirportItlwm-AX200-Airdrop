// Peer-facing AWDL frames: election TLVs, master indication, IPv6 data
// encapsulation and the two ICMPv6 requests used for neighbour discovery.
// Wire bytes are fixed by the protocol; this layer only assembles them.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <AWDL/AWDLChannels.hpp>
#include <AWDL/AWDLDataPayload.hpp>

namespace AWDL {

constexpr size_t peerTLVPrefixBytes = 24 + 44;
constexpr size_t peerTLVSuffixBytes = 12;

struct ElectionAdvert {
    uint8_t master[6];
    uint8_t sync[6];
    uint32_t height;
    uint32_t masterMetric;
    uint32_t masterCounter;
};

namespace peer_probe_detail {

// TLV type numbers carried on the peer wire; grouped so the scan can dispatch
// by a small lookup instead of a chain of equality tests.
enum class WireType : uint8_t {
    Sync = 4,
    Master = 5,
    Rates = 7,
    Schedule = 18,
    Election = 24,
};

// Offsets inside an election v2 TLV value, measured from the value byte.
constexpr size_t electionMetricOffset = 24;
constexpr size_t electionIdOffset = 28;
constexpr size_t electionCounterOffset = 36;
constexpr size_t electionMinValueBytes = 40;
constexpr size_t electionMinScanBytes = 28;

// A strict TLV cursor. A short tail or an overlong value is malformed, not
// simply "end of list"; callers need that distinction for validation.
class TlvCursor {
public:
    TlvCursor(const uint8_t *bytes, size_t length)
        : bytes_(bytes), length_(length)
    {
    }

    bool next(uint8_t &type, const uint8_t *&value, size_t &valueBytes)
    {
        if (at_ > length_ || (length_ - at_) < 3) {
            malformed_ = at_ < length_;
            return false;
        }
        const size_t count = read16(bytes_ + at_ + 1);
        if (count > (length_ - at_ - 3)) {
            malformed_ = true;
            return false;
        }
        last_ = at_;
        type = bytes_[at_];
        value = bytes_ + at_ + 3;
        valueBytes = count;
        at_ += 3 + count;
        return true;
    }

    bool malformed() const { return malformed_; }
    size_t lastOffset() const { return last_; }

private:
    const uint8_t *bytes_;
    size_t length_;
    size_t at_ = 0;
    size_t last_ = 0;
    bool malformed_ = false;
};

// Locate the first election TLV whose value is at least minBytes long.
// A malformed run reports as absent, matching the validation callers need.
inline const uint8_t *findElectionValue(const uint8_t *tlvs, size_t length,
                                        size_t minBytes)
{
    if (!tlvs)
        return nullptr;

    TlvCursor cursor(tlvs, length);
    uint8_t type = 0;
    const uint8_t *value = nullptr;
    size_t bytes = 0;

    while (cursor.next(type, value, bytes)) {
        if (type == static_cast<uint8_t>(WireType::Election) && bytes >= minBytes)
            return value;
    }
    return nullptr;
}

inline void copyAddress(uint8_t *destination, const uint8_t *source)
{
    for (unsigned index = 0; index < 6; ++index)
        destination[index] = source[index];
}

inline void emitTlv16(uint8_t *tlv, uint8_t type, uint16_t length)
{
    tlv[0] = type;
    write16(tlv + 1, length);
}

inline bool addressIsSet(const uint8_t *address)
{
    for (unsigned index = 0; index < 6; ++index) {
        if (address[index] != 0)
            return true;
    }
    return false;
}

inline bool addressEquals(const uint8_t *left, const uint8_t *right)
{
    for (unsigned index = 0; index < 6; ++index) {
        if (left[index] != right[index])
            return false;
    }
    return true;
}

inline uint32_t accumulateChecksum(uint32_t sum, const uint8_t *bytes,
                                   size_t length)
{
    for (size_t index = 0; index < length; index += 2) {
        const uint32_t high = static_cast<uint32_t>(bytes[index]) << 8;
        const uint32_t low =
            (index + 1 < length) ? bytes[index + 1] : 0;
        sum += high | low;
    }
    return sum;
}

inline void writeAwdlHeader(uint8_t *output, const uint8_t *destination,
                            const uint8_t *source, uint16_t sequence)
{
    for (unsigned index = 0; index < 24; ++index)
        output[index] = 0;
    output[0] = 0x08;

    uint8_t bssid[6] = {0, 0x25, 0, 0xff, 0x94, 0x73};
    copyAddress(output + 4, destination);
    copyAddress(output + 10, source);
    copyAddress(output + 16, bssid);
    write16(output + 22, static_cast<uint16_t>((sequence & 4095) << 4));
}

// Reject an ethernet frame that cannot be carried; callers have already
// verified the output pointer and writer slot are non-null.
inline BuildResult rejectDataFrame(const uint8_t *eth, size_t length,
                                   const uint8_t *own)
{
    if (length < (14 + 40) || eth[12] != 0x86 || eth[13] != 0xdd)
        return BuildResult::Invalid;
    const bool destinationSet = addressIsSet(eth);
    const bool sourceMatches = addressEquals(eth + 6, own);
    if (!destinationSet || !sourceMatches || (*own & 1) != 0 ||
        !validIPv6Payload(eth + 14, length - 14))
        return BuildResult::Invalid;
    return BuildResult::Ready;
}

// Hand an assembled IPv6 payload to the native framing path and report how
// many caller-owned bytes were filled.
inline BuildResult deliverPayload(const uint8_t *ip, size_t length,
                                  uint16_t sequence, uint8_t *output,
                                  size_t available, size_t *written)
{
    size_t payload = 0;
    const BuildResult result = buildIPv6DataPayload(
        ip, length, sequence, output + 24, available - 24, &payload);
    if (result != BuildResult::Ready)
        return result;
    *written = 24 + payload;
    return BuildResult::Ready;
}

inline void writeElectionPrefix(uint8_t *prefix, const uint8_t *address,
                                uint8_t channel, uint8_t channelClass,
                                const uint8_t *slots,
                                const ElectionAdvert *replacement,
                                uint32_t observedMetric)
{
    emitTlv16(prefix, 5, 21);
    copyAddress(prefix + 3 + 5,
               replacement ? replacement->master : address);
    if (replacement) {
        const uint32_t height = replacement->height;
        prefix[3 + 3] = static_cast<uint8_t>(height > 0xff ? 0xff : height);
    }
    write32(prefix + 3 + 11,
            replacement ? replacement->masterMetric : observedMetric);
    write32(prefix + 3 + 15, observedMetric);

    uint8_t *schedule = prefix + 24;
    emitTlv16(schedule, 18, 41);
    uint8_t sequenceHeader[6] = {15, 3, 0, 3, 0xff, 0xff};
    for (unsigned index = 0; index < 6; ++index)
        schedule[3 + index] = sequenceHeader[index];

    const uint8_t classForSlots =
        channelClass ? channelClass : globalOperatingClass20(channel);
    for (unsigned index = 0; index < 16; ++index) {
        const uint8_t slot = slots ? slots[index] : channel;
        schedule[9 + 2 * index] = slot;
        schedule[10 + 2 * index] =
            slot == channel ? classForSlots
                            : globalOperatingClass20(slot);
    }
}

inline void writeRateSuffix(uint8_t *suffix, bool twoStreams)
{
    for (size_t index = 0; index < peerTLVSuffixBytes; ++index)
        suffix[index] = 0;
    emitTlv16(suffix, 7, 9);
    suffix[3 + 2] = 0x6f;
    suffix[3 + 4] = 0x1b;
    suffix[3 + 5] = 0xff;
    if (twoStreams)
        suffix[3 + 6] = 0xff;
}

}  // namespace peer_probe_detail

inline bool templateSelfElection(const uint8_t *tlvs, size_t length,
                                 uint32_t *selfMetric, uint32_t *selfCounter)
{
    using peer_probe_detail::WireType;

    const uint8_t *election = peer_probe_detail::findElectionValue(
        tlvs, length, peer_probe_detail::electionMinValueBytes);
    if (!election)
        return false;

    if (selfMetric)
        *selfMetric = read32(election + peer_probe_detail::electionMetricOffset);
    if (selfCounter)
        *selfCounter = read32(election + peer_probe_detail::electionCounterOffset);
    return true;
}

inline bool templateSelfElectionId(const uint8_t *tlvs, size_t length,
                                   uint32_t *electionId)
{
    if (!electionId)
        return false;

    const uint8_t *election = peer_probe_detail::findElectionValue(
        tlvs, length, peer_probe_detail::electionMinValueBytes);
    if (!election)
        return false;

    *electionId = read32(election + peer_probe_detail::electionIdOffset);
    return true;
}

namespace peer_probe_detail {

// Input gates shared by the two peer-TLV builders. Each failure mode keeps
// the original ordering so validation side effects (none here) are unchanged.
enum class InputGate : uint8_t { Pass, BadPointer, BadSchedule, BadChannel, BadClass };

inline InputGate checkExtendInputs(const uint8_t *tlvs, const size_t *length,
                                   const uint8_t *address, const uint8_t *slots,
                                   uint8_t channel, uint8_t channelClass)
{
    if (!tlvs || !length || !address)
        return InputGate::BadPointer;
    if (slots && !encodableSchedule(slots))
        return InputGate::BadSchedule;
    if (!fixedScheduleChannel(channel))
        return InputGate::BadChannel;
    if (channelClass != 0 && channelClass != globalOperatingClass20(channel) &&
        !(channelClass == 128 && channel > 14))
        return InputGate::BadClass;
    return InputGate::Pass;
}

// Result of walking an existing TLV run before anything is rewritten.
struct ExistingRun {
    const uint8_t *election = nullptr;
    size_t electionLength = 0;   // its body length: 40 or more carries the template's own counter at +36
    bool nativeRates = false;
    bool malformed = false;
};

inline ExistingRun inspectExisting(const uint8_t *tlvs, size_t oldLength)
{
    ExistingRun state;
    TlvCursor cursor(tlvs, oldLength);
    uint8_t type = 0;
    const uint8_t *value = nullptr;
    size_t valueBytes = 0;

    while (cursor.next(type, value, valueBytes)) {
        if (type == static_cast<uint8_t>(WireType::Master) ||
            type == static_cast<uint8_t>(WireType::Schedule)) {
            state.malformed = true;
            return state;
        }
        if (type == static_cast<uint8_t>(WireType::Rates))
            state.nativeRates = true;
        if (type == static_cast<uint8_t>(WireType::Election) &&
            valueBytes >= electionMinScanBytes) {
            state.election = value;
            state.electionLength = valueBytes;
        }
    }
    state.malformed = cursor.malformed();
    return state;
}

// Rewrite the elected master/sync/metric fields inside an existing election TLV.
inline void applyReplacement(uint8_t *election, const ElectionAdvert *replacement)
{
    copyAddress(election, replacement->master);
    copyAddress(election + 6, replacement->sync);
    write32(election + 12, replacement->masterCounter);
    write32(election + 16, replacement->height);
    write32(election + 20, replacement->masterMetric);
}

}  // namespace peer_probe_detail

inline bool extendWithPeerTLVs(uint8_t *tlvs, size_t *length, size_t capacity,
                               const uint8_t *address, uint8_t channel = 6,
                               uint8_t channelClass = 0,
                               bool twoStreams = false,
                               const uint8_t *slots = nullptr,
                               const ElectionAdvert *election2 = nullptr)
{
    using peer_probe_detail::InputGate;
    using peer_probe_detail::ExistingRun;

    if (peer_probe_detail::checkExtendInputs(tlvs, length, address, slots,
                                             channel, channelClass) !=
        InputGate::Pass)
        return false;

    const size_t oldLength = *length;
    if (oldLength > capacity)
        return false;

    ExistingRun existing = peer_probe_detail::inspectExisting(tlvs, oldLength);
    if (existing.malformed || !existing.election)
        return false;

    const size_t suffixBytes =
        existing.nativeRates ? 0 : peerTLVSuffixBytes;
    if ((capacity - oldLength) < (peerTLVPrefixBytes + suffixBytes))
        return false;

    const uint32_t metric = read32(existing.election +
                                  peer_probe_detail::electionMetricOffset);
    if (election2) {
        uint8_t *editable = const_cast<uint8_t *>(existing.election);
        ElectionAdvert adjusted = *election2;
        // While the Mac is its own master, the election TLV's master counter is its own counter from this same
        // template, as on Apple devices; the election result's copy is from an earlier template and lagged one step
        // behind at each counter change (frame parity audit, fix 4).
        bool selfMaster = existing.electionLength >= 40;
        for (unsigned i = 0; i < 6 && selfMaster; ++i)
            selfMaster = adjusted.master[i] == address[i];
        if (selfMaster)
            adjusted.masterCounter = read32(existing.election + 36);
        peer_probe_detail::applyReplacement(editable, &adjusted);
    }

    size_t index = oldLength;
    while (index > 0) {
        --index;
        tlvs[index + peerTLVPrefixBytes] = tlvs[index];
    }

    uint8_t *prefix = tlvs;
    for (size_t zero = 0; zero < peerTLVPrefixBytes; ++zero)
        prefix[zero] = 0;
    peer_probe_detail::writeElectionPrefix(prefix, address, channel,
                                           channelClass, slots, election2,
                                           metric);

    if (existing.nativeRates) {
        *length = oldLength + peerTLVPrefixBytes;
        return true;
    }

    uint8_t *suffix = tlvs + peerTLVPrefixBytes + oldLength;
    peer_probe_detail::writeRateSuffix(suffix, twoStreams);
    *length = oldLength + peerTLVPrefixBytes + peerTLVSuffixBytes;
    return true;
}

inline bool masterIndicationWellFormed(const uint8_t *source, size_t length)
{
    if (!source || length == 0)
        return false;

    bool hasElection = false;
    peer_probe_detail::TlvCursor cursor(source, length);
    uint8_t type = 0;
    const uint8_t *value = nullptr;
    size_t valueBytes = 0;

    while (cursor.next(type, value, valueBytes)) {
        if (type == static_cast<uint8_t>(peer_probe_detail::WireType::Election) &&
            valueBytes >= peer_probe_detail::electionMinScanBytes)
            hasElection = true;
    }

    return !cursor.malformed() && hasElection;
}

inline bool buildMasterIndicationTLVs(const uint8_t *source, size_t length,
                                      const uint8_t *address, uint8_t *output,
                                      size_t capacity, size_t *written,
                                      uint8_t channel = 6,
                                      uint8_t channelClass = 0,
                                      bool twoStreams = false,
                                      const uint8_t *slots = nullptr,
                                      const ElectionAdvert *election2 = nullptr)
{
    if (!source || !address || !output || !written || length == 0)
        return false;

    // Types the native builder already supplies or duplicates; everything
    // else is copied byte for byte.
    bool dropped;

    size_t used = 0;
    peer_probe_detail::TlvCursor cursor(source, length);
    uint8_t type = 0;
    const uint8_t *value = nullptr;
    size_t valueBytes = 0;

    while (cursor.next(type, value, valueBytes)) {
        switch (type) {
            // 7 stays: macOS's own data rate TLV takes its place in a real Mac's master indication, and
            // extendWithPeerTLVs then adds none of its own (frame parity audit, fix 5).
            case 4:
            case 18:
            case 5:
                dropped = true;
                break;
            default:
                dropped = false;
                break;
        }
        if (dropped)
            continue;

        const size_t total = 3 + valueBytes;
        if ((capacity - used) < total)
            return false;
        for (size_t index = 0; index < total; ++index)
            output[used + index] = source[cursor.lastOffset() + index];
        used += total;
    }
    if (cursor.malformed())
        return false;

    if (!extendWithPeerTLVs(output, &used, capacity, address, channel,
                            channelClass, twoStreams, slots, election2))
        return false;
    *written = used;
    return true;
}

inline BuildResult buildDataFrameFromEthernet(const uint8_t *eth,
                                               size_t length,
                                               const uint8_t *own,
                                               uint16_t sequence,
                                               uint8_t *output,
                                               size_t available,
                                               size_t *written,
                                               bool plain = false)
{
    if (!eth || !own || !output || !written)
        return BuildResult::Invalid;

    if (peer_probe_detail::rejectDataFrame(eth, length, own) !=
        BuildResult::Ready)
        return BuildResult::Invalid;

    if (plain)
    {
        // #155 point 2: llw0's frames are QoS Data on TID 7 with a plain RFC 1042 LLC/SNAP (0x86dd) and
        // no 8-byte AWDL data header. Group frames carry QoS No-Ack (0x20), as the camera's RTCP and
        // mDNS do. The phone's realtime flow is TID 7 as well, so one priority ladder covers both.
        constexpr uint8_t kLlwQosTid = 7;
        const bool group = (eth[0] & 1) != 0;
        if (available < (26 + 8 + (length - 14)))
            return BuildResult::NoSpace;
        for (unsigned i = 0; i < 24; ++i)
            output[i] = 0;
        output[0] = 0x88;
        for (unsigned i = 0; i < 6; ++i)
        {
            output[4 + i] = eth[i];
            output[10 + i] = eth[6 + i];
            output[16 + i] = i == 0 ? 0x00 : i == 1 ? 0x25 : i == 2 ? 0x00 : i == 3 ? 0xff : i == 4 ? 0x94 : 0x73;
        }
        write16(output + 22, uint16_t((sequence & 4095) << 4));
        output[24] = kLlwQosTid;
        output[25] = group ? 0x20 : 0x00;
        static const uint8_t snap[8] = {0xaa, 0xaa, 3, 0, 0, 0, 0x86, 0xdd};
        for (unsigned i = 0; i < 8; ++i)
            output[26 + i] = snap[i];
        for (size_t i = 0; i < length - 14; ++i)
            output[34 + i] = eth[14 + i];
        *written = 34 + (length - 14);
        return BuildResult::Ready;
    }

    if (available < (24 + 16 + (length - 14)))
        return BuildResult::NoSpace;

    peer_probe_detail::writeAwdlHeader(output, eth, own, sequence);
    return peer_probe_detail::deliverPayload(eth + 14, length - 14, sequence,
                                             output, available, written);
}

inline void linkLocalFromAddress(const uint8_t *mac, uint8_t *ip)
{
    for (unsigned index = 0; index < 16; ++index)
        ip[index] = 0;

    // EUI-64 expansion: output slot, source MAC index (0xff = fixed byte), value.
    struct Slot {
        uint8_t out;
        uint8_t macIndex;
        uint8_t fixed;
    };
    Slot slots[10] = {
        {0, 0xff, 0xfe}, {1, 0xff, 0x80}, {8, 0, 0},
        {9, 1, 0},       {10, 2, 0},     {11, 0xff, 0xff},
        {12, 0xff, 0xfe}, {13, 3, 0},    {14, 4, 0}, {15, 5, 0},
    };

    for (unsigned index = 0; index < sizeof(slots) / sizeof(slots[0]); ++index) {
        const Slot &slot = slots[index];
        if (slot.macIndex == 0xff) {
            ip[slot.out] = slot.fixed;
        } else if (slot.macIndex == 0) {
            ip[slot.out] = static_cast<uint8_t>(mac[0] ^ 2);
        } else {
            ip[slot.out] = mac[slot.macIndex];
        }
    }
}

inline uint16_t icmpv6Checksum(const uint8_t *packet, size_t length)
{
    uint32_t sum = 0;
    sum = peer_probe_detail::accumulateChecksum(sum, packet + 8, 32);
    sum += static_cast<uint32_t>(length - 40);
    sum += 58;
    sum = peer_probe_detail::accumulateChecksum(sum, packet + 40, length - 40);

    while ((sum >> 16) != 0)
        sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

enum class PeerRequest { Neighbor, Echo };

constexpr size_t peerRequestICMPBytes(PeerRequest request)
{
    return request == PeerRequest::Neighbor ? 32 : 24;
}

namespace peer_probe_detail {

// Fill the ICMP body for one request kind inside the already-staged IPv6
// header. Neighbor solicitation carries our link-layer address; echo carries a
// fixed identifier and an incrementing payload.
// Stage the fixed IPv6 header: version/traffic-class placeholder, next header
// and hop limit, our link-local address and the peer's address.
inline void stageIpHeader(uint8_t *ip, const uint8_t *own,
                          const uint8_t *peerIP, size_t icmpBytes)
{
    ip[0] = 0x60;
    ip[5] = static_cast<uint8_t>(icmpBytes);
    ip[6] = 58;
    ip[7] = 255;
    linkLocalFromAddress(own, ip + 8);
    for (unsigned index = 0; index < 16; ++index)
        ip[24 + index] = peerIP[index];
}

inline void fillRequestIcmp(PeerRequest request, const uint8_t *own,
                            const uint8_t *peerIP, uint16_t sequence,
                            uint8_t *ip)
{
    if (request == PeerRequest::Neighbor) {
        ip[40] = 135;
        for (unsigned index = 0; index < 16; ++index)
            ip[48 + index] = peerIP[index];
        ip[64] = 1;
        ip[65] = 1;
        for (unsigned index = 0; index < 6; ++index)
            ip[66 + index] = own[index];
    } else {
        ip[40] = 128;
        ip[44] = 0x49;
        ip[45] = 0x54;
        ip[46] = static_cast<uint8_t>(sequence >> 8);
        ip[47] = static_cast<uint8_t>(sequence);
        for (unsigned index = 0; index < 16; ++index)
            ip[48 + index] = static_cast<uint8_t>(0xa0 + index);
    }
}

}  // namespace peer_probe_detail

inline BuildResult buildPeerRequest(PeerRequest request, const uint8_t *own,
                                    const uint8_t *peer,
                                    const uint8_t *peerIP, uint16_t sequence,
                                    uint8_t *output, size_t available,
                                    size_t *written)
{
    if (!own || !peer || !peerIP || !output || !written ||
        (*own & 1) != 0 || (*peer & 1) != 0)
        return BuildResult::Invalid;

    if (!peer_probe_detail::addressIsSet(own) ||
        !peer_probe_detail::addressIsSet(peer))
        return BuildResult::Invalid;

    const size_t icmp = peerRequestICMPBytes(request);
    uint8_t ip[40 + 32] = {};
    peer_probe_detail::stageIpHeader(ip, own, peerIP, icmp);
    peer_probe_detail::fillRequestIcmp(request, own, peerIP, sequence, ip);

    const uint16_t checksum = icmpv6Checksum(ip, 40 + icmp);
    ip[42] = static_cast<uint8_t>(checksum >> 8);
    ip[43] = static_cast<uint8_t>(checksum);

    if (available < (24 + 16 + 40 + icmp))
        return BuildResult::NoSpace;

    peer_probe_detail::writeAwdlHeader(output, peer, own, sequence);
    return peer_probe_detail::deliverPayload(ip, 40 + icmp, sequence,
                                             output, available, written);
}

}  // namespace AWDL
