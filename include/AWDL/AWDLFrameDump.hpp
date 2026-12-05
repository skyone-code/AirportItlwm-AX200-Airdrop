// Diagnostic ring of recently built and recently heard AWDL action frames.
// Entries are exposed as raw registry bytes; nothing here changes a frame.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace AWDL {

constexpr size_t kFrameDumpBytes = 640;
constexpr unsigned kFrameDumpEntries = 8;
constexpr uint64_t kFrameDumpGapUS = 100000;
constexpr size_t kFrameDumpHeader = 8;

struct FrameDumpEntry {
    uint32_t ms;
    uint16_t length;
    uint8_t channel;
    uint8_t cut;
    uint8_t bytes[kFrameDumpBytes];
};

struct FrameDump {
    FrameDumpEntry entry[kFrameDumpEntries];
    uint32_t next;
    uint64_t lastUS;
    uint32_t skipped;
};

static inline bool dumpGapActive(const FrameDump &dump, uint64_t nowUS)
{
    return dump.lastUS != 0 && nowUS >= dump.lastUS &&
           (nowUS - dump.lastUS) < kFrameDumpGapUS;
}

static inline void writeLe32(uint8_t *p, uint32_t value)
{
    p[0] = static_cast<uint8_t>(value);
    p[1] = static_cast<uint8_t>(value >> 8);
    p[2] = static_cast<uint8_t>(value >> 16);
    p[3] = static_cast<uint8_t>(value >> 24);
}

static inline void writeLe16(uint8_t *p, uint16_t value)
{
    p[0] = static_cast<uint8_t>(value);
    p[1] = static_cast<uint8_t>(value >> 8);
}

static inline bool vendorTagMatches(const uint8_t *frame)
{
    return frame[24] == 0x7f && frame[25] == 0x00 && frame[26] == 0x17 &&
           frame[27] == 0xf2 && frame[28] == 0x08;
}

inline bool frameDumpNote(FrameDump &dump, uint64_t nowUS, const uint8_t *data,
                          size_t length, uint8_t channel)
{
    if (data == nullptr || length == 0)
        return false;

    if (dumpGapActive(dump, nowUS)) {
        ++dump.skipped;
        return false;
    }

    FrameDumpEntry &slot = dump.entry[dump.next % kFrameDumpEntries];
    const size_t kept = (length < kFrameDumpBytes) ? length : kFrameDumpBytes;
    memcpy(slot.bytes, data, kept);
    slot.ms = static_cast<uint32_t>(nowUS / 1000);
    slot.length = static_cast<uint16_t>(kept);
    slot.channel = channel;
    slot.cut = (kept < length) ? 1 : 0;
    ++dump.next;
    dump.lastUS = (nowUS != 0) ? nowUS : 1;
    return true;
}

inline size_t frameDumpSerialize(const FrameDump &dump, uint8_t *out, size_t capacity)
{
    const uint32_t available =
        (dump.next < kFrameDumpEntries) ? dump.next : kFrameDumpEntries;
    const uint32_t first = dump.next - available;
    size_t used = 0;

    for (uint32_t k = 0; k < available; ++k) {
        const FrameDumpEntry &slot = dump.entry[(first + k) % kFrameDumpEntries];
        const size_t total = kFrameDumpHeader + slot.length;
        if (used + total > capacity)
            break;

        uint8_t *p = out + used;
        writeLe32(p, slot.ms);
        writeLe16(p + 4, slot.length);
        p[6] = slot.channel;
        p[7] = slot.cut;
        memcpy(p + kFrameDumpHeader, slot.bytes, slot.length);
        used += total;
    }
    return used;
}

inline bool frameDumpIsSync(const uint8_t *frame, size_t length)
{
    if (length < 32 || frame[0] != 0xd0)
        return false;
    if (!vendorTagMatches(frame))
        return false;
    return frame[30] == 0 || frame[30] == 3;
}

}  // namespace AWDL
