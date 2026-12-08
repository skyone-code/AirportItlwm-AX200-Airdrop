// Serialization of the listener's local fixed-channel schedule. This is not
// peer synchronization and it does not arm a transmit timer.
#pragma once
#include <string.h>
#include <AWDL/AWDLSyncPrefix.hpp>
#include <AWDL/AWDLChannels.hpp>

namespace AWDL {

namespace local_schedule_detail {

constexpr size_t kSlotFlagBase = 39;
constexpr size_t kSlotChannelBase = 40;
constexpr unsigned kSlotCount = 16;      // capacity of the table we can carry
constexpr unsigned kSlotCountMin = 1;
// 39 header bytes + 2 bytes per entry; a 12-entry table is 63 bytes, a 16-entry one 73.
inline size_t payloadBytesFor(unsigned slotCount)
{
    return kSlotChannelBase + 2 * slotCount;
}
constexpr uint16_t kMaxAwPeriod = 16383;

struct ScheduleTiming {
    uint64_t elapsedTU;
    uint32_t extendedTU;
    uint32_t phaseTU;
    uint16_t counter;
};

}  // namespace local_schedule_detail

inline BuildResult buildLocalFixedSchedule(const SyncPrefix &settings,
                                           uint64_t epochUS, uint64_t nowUS,
                                           uint16_t initialAW, uint8_t *output,
                                           size_t available, size_t *written,
                                           const uint8_t *slots = nullptr,
                                           unsigned slotCount = local_schedule_detail::kSlotCount)
{
    using namespace local_schedule_detail;

    // The entry count is a value we can adapt to the peer, never a literal 16: an iPhone
    // announces 12 entries and a mismatch here is what macOS reports as "Mismatching channel
    // sequence slots with peer" while it reshuffles the plan every cycle.
    if (slotCount < local_schedule_detail::kSlotCountMin ||
        slotCount > local_schedule_detail::kSlotCount)
        return BuildResult::Invalid;
    if (slots != nullptr && !encodableSchedule(slots))
        return BuildResult::Invalid;

    const bool argumentsUsable = output != nullptr && written != nullptr &&
        nowUS >= epochUS && (initialAW & 3) == 0;
    if (!argumentsUsable)
        return BuildResult::Invalid;

    const bool channelUsable = fixedScheduleChannel(settings.nextChannel) &&
        settings.masterChannel == settings.nextChannel;
    if (!channelUsable)
        return BuildResult::Invalid;

    const bool periodUsable = settings.awPeriod != 0 &&
        settings.awPeriod <= kMaxAwPeriod &&
        settings.commonLength <= settings.awPeriod;
    if (!periodUsable)
        return BuildResult::Invalid;

    const size_t payloadBytes = kSlotChannelBase + 2 * slotCount;
    if (available < payloadBytes)
        return BuildResult::NoSpace;

    const uint64_t elapsedTU = (nowUS - epochUS) / 1024;
    const uint32_t extendedTU = static_cast<uint32_t>(settings.awPeriod) * 4;
    const ScheduleTiming timing = {
        elapsedTU,
        extendedTU,
        static_cast<uint32_t>(elapsedTU % extendedTU),
        static_cast<uint16_t>(((elapsedTU / settings.awPeriod) + initialAW) & 0xffff)
    };

    SyncPrefix prefix = settings;
    prefix.txDownCounter = static_cast<uint16_t>(timing.extendedTU - timing.phaseTU);
    prefix.remainingAW = timing.phaseTU < prefix.commonLength
        ? static_cast<uint16_t>(prefix.commonLength - timing.phaseTU)
        : 0;

    uint8_t payload[kSlotChannelBase + 2 * kSlotCount] = {};
    size_t prefixLength = 0;
    const BuildResult prefixResult =
        buildSyncPrefix(prefix, payload, sizeof(payload), &prefixLength);
    if (prefixResult != BuildResult::Ready)
        return prefixResult;

    struct Patch { uint8_t offset; uint8_t value; };
    Patch patches[] = {
        {27, 4},
        {33, static_cast<uint8_t>(slotCount - 1)},   // announced entry count - 1
        {34, 1}, {36, 3}, {37, 0xff}, {38, 0xff}
    };
    for (const auto &patch : patches)
        payload[patch.offset] = patch.value;
    write16(payload + 29, timing.counter);

    uint8_t *flagCursor = payload + kSlotFlagBase;
    uint8_t *channelCursor = payload + kSlotChannelBase;
    for (unsigned index = 0; index < slotCount; ++index) {
        const uint8_t channel = slots != nullptr ? slots[index] : settings.nextChannel;
        flagCursor[0] = legacySlotFlags(channel);
        channelCursor[0] = channel;
        flagCursor += 2;
        channelCursor += 2;
    }

    memcpy(output, payload, payloadBytes);
    *written = payloadBytes;
    return BuildResult::Ready;
}

}  // namespace AWDL
