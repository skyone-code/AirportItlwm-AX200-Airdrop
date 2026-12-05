// Encodes the fixed 27-byte synchronization prefix only.
// The channel sequence, election payload, static template and calibrated
// transmit timestamp are supplied by the caller through other builders.

#pragma once

#include <AWDL/AWDLFrameBuilder.hpp>

namespace AWDL {

struct SyncPrefix {
    uint8_t nextChannel, masterChannel, guardTime;
    uint16_t txDownCounter, awPeriod, afPeriod, flags;
    uint16_t extensionLength, commonLength, remainingAW;
    uint8_t minExtension, multicastExtension, unicastExtension, actionExtension;
    uint8_t master[6];
};

namespace sync_prefix_detail {

constexpr size_t kPrefixLength = 27;
constexpr size_t kMasterOffset = 21;

inline bool masterHasAddress(const uint8_t *address)
{
    for (size_t i = 0; i < 6; ++i) {
        if (address[i] != 0)
            return true;
    }
    return false;
}

inline bool masterIsUnicast(const uint8_t *address)
{
    return (address[0] & 1) == 0;
}

inline bool isUsableMaster(const uint8_t *address)
{
    return masterHasAddress(address) && masterIsUnicast(address);
}

inline void storeLe16(uint8_t *destination, uint16_t value)
{
    destination[0] = uint8_t(value);
    destination[1] = uint8_t(value >> 8);
}

}  // namespace sync_prefix_detail

// Returns Invalid before inspecting `available` when the prefix itself is
// unusable or the output pointers are missing. No byte is changed unless the
// complete 27-byte prefix can be produced.
inline BuildResult buildSyncPrefix(const SyncPrefix &prefix, uint8_t *output,
                                   size_t available, size_t *written)
{
    using namespace sync_prefix_detail;

    const bool pointersOk = output != nullptr && written != nullptr;
    if (!pointersOk)
        return BuildResult::Invalid;

    const bool masterOk = isUsableMaster(prefix.master);
    if (!masterOk)
        return BuildResult::Invalid;

    const bool identityOk = prefix.nextChannel != 0 && prefix.masterChannel != 0;
    const bool periodOk = prefix.awPeriod != 0 && prefix.afPeriod != 0;
    if (!identityOk || !periodOk)
        return BuildResult::Invalid;

    if (available < kPrefixLength)
        return BuildResult::NoSpace;

    struct U8Field { size_t offset; uint8_t SyncPrefix::*field; };
    struct U16Field { size_t offset; uint16_t SyncPrefix::*field; };
    U8Field u8Fields[] = {
        {0, &SyncPrefix::nextChannel},
        {3, &SyncPrefix::masterChannel},
        {4, &SyncPrefix::guardTime},
        {17, &SyncPrefix::minExtension},
        {18, &SyncPrefix::multicastExtension},
        {19, &SyncPrefix::unicastExtension},
        {20, &SyncPrefix::actionExtension}
    };
    U16Field u16Fields[] = {
        {1, &SyncPrefix::txDownCounter},
        {5, &SyncPrefix::awPeriod},
        {7, &SyncPrefix::afPeriod},
        {9, &SyncPrefix::flags},
        {11, &SyncPrefix::extensionLength},
        {13, &SyncPrefix::commonLength},
        {15, &SyncPrefix::remainingAW}
    };

    for (const auto &slot : u8Fields)
        output[slot.offset] = prefix.*(slot.field);
    for (const auto &slot : u16Fields)
        storeLe16(output + slot.offset, prefix.*(slot.field));
    for (size_t i = 0; i < 6; ++i)
        output[kMasterOffset + i] = prefix.master[i];

    *written = kPrefixLength;
    return BuildResult::Ready;
}

}  // namespace AWDL
