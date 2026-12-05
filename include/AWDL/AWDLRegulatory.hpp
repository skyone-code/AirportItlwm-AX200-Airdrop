// Regulatory observations reported by firmware.  Purely read-only: no
// channel, country, or request origin is modified here.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace AWDL {

struct MccSample {
    uint32_t uptimeSeconds;
    uint16_t mcc;
    uint8_t source;
    uint8_t status;
    uint8_t state;
    uint8_t trigger;
    uint8_t bssChannel;
    uint8_t reserved;
    uint32_t channel149;
    uint32_t channel36;
    uint32_t channel6;
};

constexpr uint32_t kMccEchoIntervalSeconds = 30;

constexpr bool mccEchoDue(bool answered, uint32_t nowSeconds,
                          uint32_t lastSeconds)
{
    if (!answered)
        return true;
    if (nowSeconds < lastSeconds)
        return true;
    return nowSeconds - lastSeconds >= kMccEchoIntervalSeconds;
}

enum MccSampleTrigger : uint8_t {
    kMccRead = 0,
    kMccReadAfterNotice = 1,
    kMccBiosReply = 2,
    kMccEchoReply = 3,
    kMccPeerReply = 4,
};

constexpr uint8_t kMccSourceWifi = 5;

constexpr bool countryNoticeUsable(uint16_t mcc, uint8_t source)
{
    if (source != kMccSourceWifi)
        return false;

    const uint8_t hi = static_cast<uint8_t>(mcc >> 8);
    const uint8_t lo = static_cast<uint8_t>(mcc & 0xff);
    const bool letters =
        hi >= 'A' && hi <= 'Z' && lo >= 'A' && lo <= 'Z';
    if (!letters)
        return false;
    return mcc != static_cast<uint16_t>('Z' << 8 | 'Z');
}

struct BeaconCountry {
    uint8_t first;
    uint8_t second;
    uint8_t channel;
    uint8_t reserved;
    uint32_t count;
};

struct PeerCountryState {
    uint16_t candidate = 0;
    uint16_t confirmed = 0;
    unsigned run = 0;
    unsigned changes = 0;
};

constexpr unsigned kPeerCountryFrames = 5;

namespace reg_detail {

// Look up a channel's flag alongside the NVM channel table.
inline bool findChannelFlag(const uint8_t *table, size_t tableCount,
                            uint8_t channel, const uint32_t *flags,
                            size_t flagCount, uint32_t *out)
{
    const size_t pairs = tableCount < flagCount ? tableCount : flagCount;
    for (size_t index = 0; index < pairs; ++index) {
        if (table[index] != channel)
            continue;
        *out = flags[index];
        return true;
    }
    return false;
}

inline bool rowMatches(const BeaconCountry &row, const uint8_t country[2],
                       uint8_t channel)
{
    return row.first == country[0] && row.second == country[1] &&
           row.channel == channel;
}

// Walk the beacon info elements; fill the country from the type-7 element.
// A truncated element stops the walk but does not fail the frame.
inline bool scanBeaconCountry(const uint8_t *frame, size_t stop,
                              uint8_t country[2])
{
    size_t at = 36;
    while (at + 2 <= stop) {
        const size_t span = frame[at + 1];
        if (at + 2 + span > stop)
            break;
        if (frame[at] == 7 && span >= 2) {
            country[0] = frame[at + 2];
            country[1] = frame[at + 3];
            return true;
        }
        at += 2 + span;
    }
    return true;
}

// Walk the action-frame TLVs; accept the type-12 country notice only when it
// holds two usable letters.
inline bool scanPeerCountry(const uint8_t *frame, size_t length,
                            uint16_t *country)
{
    size_t at = 40;
    while (at + 3 <= length) {
        const size_t value = static_cast<size_t>(frame[at + 1]) |
                            (static_cast<size_t>(frame[at + 2]) << 8);
        if (at + 3 + value > length)
            return false;

        if (frame[at] == 12) {
            if (value < 4)
                return false;
            const uint16_t found = static_cast<uint16_t>(
                (frame[at + 5] << 8) | frame[at + 6]);
            if (!countryNoticeUsable(found, kMccSourceWifi))
                return false;
            *country = found;
            return true;
        }
        at += 3 + value;
    }
    return false;
}

// Record one observed country; a different candidate restarts the run.
inline void observePeerCountry(PeerCountryState &state, uint16_t country)
{
    if (country != state.candidate) {
        if (state.candidate != 0)
            ++state.changes;
        state.candidate = country;
        state.run = 0;
    }
    ++state.run;
    if (state.run >= kPeerCountryFrames)
        state.confirmed = country;
}

}  // namespace reg_detail

inline bool regulatoryChannelFlags(const uint8_t *table, size_t tableCount,
                                   uint8_t channel, const uint32_t *flags,
                                   size_t flagCount, uint32_t *out)
{
    if (table == nullptr || flags == nullptr || out == nullptr)
        return false;
    return reg_detail::findChannelFlag(table, tableCount, channel, flags,
                                       flagCount, out);
}

inline bool beaconCountry(const uint8_t *frame, size_t captured,
                          uint8_t country[2])
{
    if (frame == nullptr || captured < 40)
        return false;
    if (frame[0] != 0x80 && frame[0] != 0x50)
        return false;

    country[0] = '-';
    country[1] = '-';
    const size_t stop = captured - 4;
    return reg_detail::scanBeaconCountry(frame, stop, country);
}

inline void noteBeaconCountry(BeaconCountry *table, unsigned capacity,
                              unsigned &count, uint32_t &overflow,
                              const uint8_t country[2], uint8_t channel)
{
    for (unsigned index = 0; index < count; ++index) {
        if (reg_detail::rowMatches(table[index], country, channel)) {
            ++table[index].count;
            return;
        }
    }

    if (count >= capacity) {
        ++overflow;
        return;
    }

    BeaconCountry &row = table[count];
    row.first = country[0];
    row.second = country[1];
    row.channel = channel;
    row.reserved = 0;
    row.count = 1;
    ++count;
}

constexpr uint64_t kBackgroundScanFirstUS = 45000000;
constexpr uint64_t kBackgroundScanEveryUS = 90000000;
constexpr uint64_t kBackgroundScanLimitUS = 15000000;
constexpr uint64_t kChannelMoveIdleUS = 10000000;
constexpr uint64_t kChannelMoveUpEveryUS = 300000000;

struct ChannelMoveState {
    bool wantUp = false;
    bool wantDown = false;
    bool skipStartupScan = false;
    bool upNoticed = false;
    uint64_t lastScanUS = 0;
    uint64_t lastUpUS = 0;
    uint64_t moveStartUS = 0;
    uint32_t lastMoveMs = 0;
};

constexpr bool forcedMoveDue(unsigned seconds, bool done, unsigned channel,
                             uint64_t nowUS)
{
    return seconds != 0 && !done && channel == 149 &&
           nowUS >= static_cast<uint64_t>(seconds) * 1000000;
}

constexpr bool backgroundScanDue(bool onFallbackChannel, bool busy,
                                 uint64_t nowUS, uint64_t lastScanUS,
                                 uint64_t lastDataUS)
{
    const uint64_t due =
        lastScanUS == 0 ? kBackgroundScanFirstUS
                        : lastScanUS + kBackgroundScanEveryUS;
    return onFallbackChannel && !busy && nowUS >= due &&
           nowUS - lastDataUS >= kChannelMoveIdleUS;
}

constexpr bool startupScanNeeded(unsigned currentChannel, bool active149)
{
    return currentChannel != 149 || !active149;
}

constexpr bool channelMoveUpAllowed(uint64_t nowUS, uint64_t lastUpUS)
{
    return lastUpUS == 0 || nowUS - lastUpUS >= kChannelMoveUpEveryUS;
}

constexpr bool channelMoveReady(bool busy, uint64_t nowUS,
                                uint64_t lastDataUS)
{
    return !busy && nowUS - lastDataUS >= kChannelMoveIdleUS;
}

inline bool peerCountryFromAction(const uint8_t *frame, size_t length,
                                  uint16_t *country)
{
    if (frame == nullptr || country == nullptr || length < 40)
        return false;
    return reg_detail::scanPeerCountry(frame, length, country);
}

inline void notePeerCountry(PeerCountryState &state, uint16_t country)
{
    reg_detail::observePeerCountry(state, country);
}

struct MccNotice {
    uint32_t uptimeSeconds;
    uint16_t mcc;
    uint8_t source;
    uint8_t reserved;
};

template <typename T>
inline bool regulatoryAppend(T *table, unsigned capacity, unsigned &count,
                             const T &entry)
{
    if (count >= capacity)
        return false;
    table[count] = entry;
    ++count;
    return true;
}

}  // namespace AWDL
