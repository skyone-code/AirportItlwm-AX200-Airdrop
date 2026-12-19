#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef KERNEL
#include <libkern/libkern.h>   // snprintf
#else
#include <stdio.h>
#endif
namespace AWDL {
// A per-second record of what reached the listener and what it sent, kept for the last kTimelineBuckets seconds.
// 2026-12-04 12:48:36 to 12:48:47: macOS logged "No Action frames" from the iPhone for 11 s while both sides ran the
// RealTimeGroup plan, and the iPhone's own log showed 89 to 100% of its sends to the Mac failing. The cumulative
// counters could not tell whether the iPhone's frames reached the driver in those seconds, or whether the Mac's own
// action frames went out. Each bucket holds, for one wall-clock second (UTC):
//   peer   AWDL action frames from a peer the driver has added (the session's peer, not other nearby devices)
//   act    all AWDL action frames received
//   fwd    action frames handed to macOS
//   data   AWDL data frames received
//   sub / ok / fail   our action frames submitted to the firmware, and their TX status
//   flags  bit 0: the listener shared the station's binding (RTG share) during the second;
//          bit 1: the listener was added
// The counters are sampled, not instrumented per frame: tick() takes the cumulative values and stores the change.
// A second with no tick (nothing received and no timer) is recorded as an empty bucket, so a silence shows as zeros.

struct TimelineCounters {
    uint32_t peerAction, action, forwarded, data, txSubmitted, txOk, txFailed;
};

struct TimelineBucket {
    uint32_t second;   // seconds since 1970-01-01 UTC
    uint16_t peerAction, action, forwarded, data, txSubmitted, txOk, txFailed;
    uint8_t flags;
};

constexpr unsigned kTimelineBuckets = 64;
constexpr uint8_t kTimelineShared = 1, kTimelineAdded = 2;

inline uint16_t timelineDelta(uint32_t now, uint32_t base)
{
    const uint32_t d = now - base;   // counters wrap as uint32_t
    return d > 0xffff ? 0xffff : uint16_t(d);
}

struct Timeline {
    TimelineBucket buckets[kTimelineBuckets];
    unsigned head;    // next bucket to write
    unsigned count;   // buckets written, at most kTimelineBuckets
    bool started;
    uint32_t second;  // the open second
    uint8_t flags;    // flags seen in the open second
    TimelineCounters base;

    void reset()
    {
        head = count = 0;
        started = false;
        second = 0;
        flags = 0;
        base = TimelineCounters{};
    }

    void push(const TimelineBucket &b)
    {
        buckets[head] = b;
        head = (head + 1) % kTimelineBuckets;
        if (count < kTimelineBuckets)
            ++count;
    }

    // Closes the open second when nowSecond has moved past it. Returns true when at least one bucket was written.
    // The change since the last close goes to the open second, with the flags seen within it; the seconds between it and nowSecond get empty
    // buckets (no more than the ring holds). A clock that went back restarts the open second without a bucket.
    bool tick(uint32_t nowSecond, const TimelineCounters &c, uint8_t nowFlags)
    {
        if (!started) {
            started = true;
            second = nowSecond;
            flags = nowFlags;
            base = c;
            return false;
        }
        if (nowSecond == second) {
            flags |= nowFlags;
            return false;
        }
        if (nowSecond < second) {
            second = nowSecond;
            flags = nowFlags;
            base = c;
            return false;
        }
        TimelineBucket b{};
        b.second = second;
        b.peerAction = timelineDelta(c.peerAction, base.peerAction);
        b.action = timelineDelta(c.action, base.action);
        b.forwarded = timelineDelta(c.forwarded, base.forwarded);
        b.data = timelineDelta(c.data, base.data);
        b.txSubmitted = timelineDelta(c.txSubmitted, base.txSubmitted);
        b.txOk = timelineDelta(c.txOk, base.txOk);
        b.txFailed = timelineDelta(c.txFailed, base.txFailed);
        b.flags = flags;
        push(b);
        const uint32_t gap = nowSecond - second - 1;
        const uint32_t empties = gap < kTimelineBuckets ? gap : kTimelineBuckets;
        for (uint32_t i = 0; i < empties; ++i) {
            TimelineBucket e{};
            e.second = nowSecond - empties + i;
            e.flags = flags & kTimelineAdded;   // the listener stays added over a silent second; sharing is not claimed
            push(e);
        }
        second = nowSecond;
        flags = nowFlags;
        base = c;
        return true;
    }

    // Oldest first, one bucket per entry: "hh:mm:ss peer P act A fwd F data D tx S/O/X [S][A]", entries joined by
    // "; ". Returns the length written (always NUL-terminated when size > 0).
    size_t format(char *out, size_t size) const
    {
        if (!size)
            return 0;
        size_t n = 0;
        out[0] = 0;
        const unsigned first = (head + kTimelineBuckets - count) % kTimelineBuckets;
        for (unsigned i = 0; i < count; ++i) {
            const TimelineBucket &b = buckets[(first + i) % kTimelineBuckets];
            const uint32_t day = b.second % 86400;
            char line[96];
            const int w = snprintf(line, sizeof(line), "%s%02u:%02u:%02u peer %u act %u fwd %u data %u tx %u/%u/%u%s%s",
                                   i ? "; " : "", unsigned(day / 3600), unsigned(day / 60 % 60), unsigned(day % 60),
                                   b.peerAction, b.action, b.forwarded, b.data, b.txSubmitted, b.txOk, b.txFailed,
                                   b.flags & kTimelineShared ? " S" : "", b.flags & kTimelineAdded ? " A" : "");
            if (w <= 0 || n + size_t(w) + 1 > size)
                break;
            for (int k = 0; k < w; ++k)
                out[n++] = line[k];
            out[n] = 0;
        }
        return n;
    }
};
}
