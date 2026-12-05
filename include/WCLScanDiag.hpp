// Scan diagnostics retained for the legacy scan path.  Only request shape,
// per-channel counters and the last directed name are kept; no SSID bytes are
// published and no scan/frame decision depends on this file.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#ifdef KERNEL
#include <libkern/libkern.h>
#else
#include <stdio.h>
#endif

namespace AWDL {

struct ScanDiag {
    static constexpr unsigned kChannels = 197;
    static constexpr unsigned kRing = 8;
    static constexpr unsigned kLine = 384;

    enum Counter { kHeard, kHeardNamed, kPassed, kPassedNamed };

    bool active;
    uint32_t id;
    uint32_t type;
    uint32_t startMs;
    uint8_t ssidLength;
    uint8_t requestedChannels;
    uint8_t channels[32];
    uint8_t name[32];
    uint8_t nameLength;
    uint16_t counts[4][kChannels];
    uint32_t heardOther;
    uint32_t passedOther;
    uint8_t lastName[32];
    uint8_t lastNameLength;
    char ring[kRing][kLine];
    uint32_t ringNext;

    void begin(uint32_t requestId, uint32_t requestType, const uint8_t *ssid,
               size_t ssidLen, const uint8_t *channelBitmap, bool restricted,
               uint32_t nowMs) {
        active = true;
        id = requestId;
        type = requestType;
        startMs = nowMs;
        const size_t keep = ssidLen < 32 ? ssidLen : 32;
        ssidLength = uint8_t(keep);
        if (keep && ssid) {
            memcpy(lastName, ssid, keep);
            lastNameLength = uint8_t(keep);
        }
        for (unsigned i = 0; i < sizeof(name); ++i)
            name[i] = lastName[i];
        nameLength = lastNameLength;
        requestedChannels = 0;
        memset(channels, 0, sizeof(channels));
        if (restricted && channelBitmap) {
            memcpy(channels, channelBitmap, sizeof(channels));
            for (unsigned channel = 1; channel < kChannels; ++channel) {
                if (channels[channel / 8] & (1U << (channel & 7)))
                    ++requestedChannels;
            }
        }
        memset(counts, 0, sizeof(counts));
        heardOther = passedOther = 0;
    }

    bool matches(const uint8_t *ssid, size_t length) const {
        if (!nameLength || !ssid || length != nameLength)
            return false;
        for (unsigned i = 0; i < nameLength; ++i) {
            if (ssid[i] != name[i])
                return false;
        }
        return true;
    }

    static bool frameSsid(const uint8_t *frame, size_t length,
                          const uint8_t **ssid, size_t *ssidLen) {
        if (!frame || length < 36 + 2)
            return false;
        const uint8_t *p = frame + 36;
        const uint8_t *end = frame + length;
        while (end - p >= 2) {
            const unsigned id = p[0];
            const unsigned len = p[1];
            if (end - p < 2 + len)
                return false;
            if (id == 0) {
                if (len > 32)
                    return false;
                *ssid = p + 2;
                *ssidLen = len;
                return true;
            }
            p += 2 + len;
        }
        return false;
    }

    void noteHeard(unsigned channel, const uint8_t *frame, size_t length) {
        if (!active)
            return;
        if (channel >= kChannels) {
            ++heardOther;
            return;
        }
        if (counts[kHeard][channel] != 0xffff)
            ++counts[kHeard][channel];
        const uint8_t *ssid = nullptr;
        size_t ssidLen = 0;
        if (frameSsid(frame, length, &ssid, &ssidLen) && matches(ssid, ssidLen) &&
            counts[kHeardNamed][channel] != 0xffff)
            ++counts[kHeardNamed][channel];
    }

    void notePassed(unsigned channel, const uint8_t *ssid, size_t ssidLen) {
        if (!active)
            return;
        if (channel >= kChannels) {
            ++passedOther;
            return;
        }
        if (counts[kPassed][channel] != 0xffff)
            ++counts[kPassed][channel];
        if (matches(ssid, ssidLen) && counts[kPassedNamed][channel] != 0xffff)
            ++counts[kPassedNamed][channel];
    }

    void finish(int32_t status, uint32_t nowMs) {
        if (!active)
            return;
        active = false;
        char *line = ring[ringNext % kRing];
        ++ringNext;
        size_t used = size_t(snprintf(line, kLine, "#%u t%u n%u%s ch%s%u %ums st%d:",
                                      id, type, ssidLength,
                                      (ssidLength == 0 && nameLength != 0) ? " (last name)" : "",
                                      requestedChannels ? "" : "all", requestedChannels,
                                      nowMs >= startMs ? nowMs - startMs : 0, status));
        if (requestedChannels && requestedChannels <= 6) {
            for (unsigned channel = 1; channel < kChannels && used < kLine; ++channel) {
                if (channels[channel / 8] & (1U << (channel & 7)))
                    used += size_t(snprintf(line + used, kLine - used, " [%u]", channel));
            }
        }
        for (unsigned pass = 0; pass < 2; ++pass) {
            for (unsigned channel = 1; channel < kChannels && used < kLine; ++channel) {
                const bool named = counts[kHeardNamed][channel] || counts[kPassedNamed][channel];
                if ((pass == 0) != named ||
                    (!counts[kHeard][channel] && !counts[kPassed][channel]))
                    continue;
                used += size_t(snprintf(line + used, kLine - used, " c%u h%u/%u p%u/%u",
                                        channel, counts[kHeard][channel],
                                        counts[kHeardNamed][channel],
                                        counts[kPassed][channel],
                                        counts[kPassedNamed][channel]));
            }
        }
        if ((heardOther || passedOther) && used < kLine)
            snprintf(line + used, kLine - used, " other h%u p%u", heardOther, passedOther);
    }

    size_t text(char *out, size_t size) const {
        if (!out || !size)
            return 0;
        out[0] = 0;
        if (!ringNext)
            return 0;
        const uint32_t count = ringNext < kRing ? ringNext : kRing;
        size_t used = 0;
        for (uint32_t n = 0; n < count && used + 1 < size; ++n) {
            const char *line = ring[(ringNext - count + n) % kRing];
            const int wrote = snprintf(out + used, size - used, "%s%s", n ? "; " : "", line);
            if (wrote < 0)
                break;
            used += size_t(wrote);
            if (used >= size) {
                used = size - 1;
                break;
            }
        }
        return used;
    }
};

}   // namespace AWDL
