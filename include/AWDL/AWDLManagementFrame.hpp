#pragma once

#include <AWDL/AWDLFrameParser.hpp>
#include <IOKit/IOReturn.h>

namespace AWDL {

// The native action-frame input accepts at most 72 bytes of side metadata.
// Only the peer address and channel prefix are populated here; the rest stay
// zero so the native parser sees a stable layout.
struct ManagementMetadata {
    uint8_t peer[6];
    uint8_t reserved[6];
    uint32_t version;
    uint32_t channel;
    uint32_t channelFlags;
    uint8_t tail[20];
    int32_t rssi;
    uint8_t tail2[24];
};
static_assert(sizeof(ManagementMetadata) == 72, "AWDL management metadata ABI");
static_assert(offsetof(ManagementMetadata, version) == 12, "AWDL channel offset");
static_assert(offsetof(ManagementMetadata, rssi) == 0x2c, "AWDL RSSI offset");

namespace management_frame_detail {

constexpr size_t kMacHeaderBytes = 24;
constexpr uint32_t kMetadataVersion = 1;
constexpr uint32_t kMaximumChannel = 255;

inline size_t actionBodyLength(size_t frameLength)
{
    return frameLength - kMacHeaderBytes;
}

inline void copyActionBody(uint8_t *destination, const uint8_t *frame, size_t bytes)
{
    const uint8_t *source = frame + kMacHeaderBytes;
    for (size_t i = 0; i < bytes; ++i)
        destination[i] = source[i];
}

inline void populateMetadata(ManagementMetadata *metadata, const uint8_t *frame,
                             uint32_t channel, uint32_t channelFlags, int32_t rssi)
{
    const uint8_t *peerSource = frame + 10;
    for (unsigned i = 0; i < 6; ++i)
        metadata->peer[i] = peerSource[i];
    metadata->version = kMetadataVersion;
    metadata->channel = channel;
    metadata->channelFlags = channelFlags;
    metadata->rssi = rssi;
}

}  // namespace management_frame_detail

// The backend consumes a submitted lease even if native parsing later rejects
// the frame. Every failure before submit returns the lease exactly once.
template <typename Backend>
IOReturn copyManagementFrame(Backend &backend, const uint8_t *frame, size_t length,
                             uint32_t channel, uint32_t channelFlags, int32_t rssi = 0)
{
    using namespace management_frame_detail;

    ActionFrame decoded{};

    const bool channelOk = channel != 0 && channel <= kMaximumChannel;
    if (!channelOk)
        return kIOReturnBadArgument;
    if (parseAction(frame, length, &decoded) != ParseResult::Valid)
        return kIOReturnBadArgument;

    const size_t bodyBytes = actionBodyLength(length);
    auto *lease = backend.acquire();
    if (lease == nullptr)
        return kIOReturnNoResources;

    auto *destination = static_cast<uint8_t *>(backend.bytes(lease));
    const bool spaceOk = destination != nullptr &&
        bodyBytes <= backend.capacity(lease);
    if (!spaceOk) {
        backend.giveBack(lease);
        return kIOReturnNoSpace;
    }

    copyActionBody(destination, frame, bodyBytes);
    backend.setLength(lease, bodyBytes);

    ManagementMetadata metadata{};
    populateMetadata(&metadata, frame, channel, channelFlags, rssi);
    backend.submit(lease, &metadata);
    return kIOReturnSuccess;
}

}  // namespace AWDL
