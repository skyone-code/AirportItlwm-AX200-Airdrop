// A small window of unicast AWDL frames in flight. Completions arrive in send
// order; after a failure the oldest failed frame is retried alone so order is
// preserved. A retry is a new in-flight frame and is never queued twice.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace AWDL {

constexpr unsigned kTxBurstCapacity = 8;
constexpr unsigned kTxFrameBytes = 1600;

constexpr unsigned txWindowFor(int requested)
{
    if (requested < 1)
        return 1U;
    if (requested > static_cast<int>(kTxBurstCapacity))
        return kTxBurstCapacity;
    return static_cast<unsigned>(requested);
}

struct BurstFrame {
    uint64_t submitUS;
    uint16_t length;
    uint8_t step;
    bool isRetry;
    bool requestedWideRate;
    uint8_t bytes[kTxFrameBytes];
};

constexpr uint64_t kTxStallUS = 3000000;

constexpr bool txStalled(bool busy, uint64_t nowUS, uint64_t busySinceUS,
                         uint64_t lastCompletionUS)
{
    if (!busy || busySinceUS == 0)
        return false;
    const uint64_t reference =
        busySinceUS > lastCompletionUS ? busySinceUS : lastCompletionUS;
    if (nowUS < reference)
        return false;
    return (nowUS - reference) >= kTxStallUS;
}

constexpr uint64_t kMulticastRepeatUS = 64U * 1024U;
constexpr unsigned kMulticastRepeatFrames = 4;

constexpr unsigned multicastRepeatsFor(int requested)
{
    if (requested < 1)
        return 1U;
    if (requested > 32)
        return 32U;
    return static_cast<unsigned>(requested);
}

struct MulticastRepeat {
    uint64_t nextUS;
    unsigned left;
    uint16_t length;
    uint8_t bytes[kTxFrameBytes];
};

struct MulticastRepeats {
    MulticastRepeat frames[kMulticastRepeatFrames];
    unsigned next;
    uint32_t overwritten;

    void reset()
    {
        next = 0;
        overwritten = 0;
        for (MulticastRepeat &frame : frames)
            frame.left = 0;
    }

    // `copies` includes the copy sent now.
    void add(const uint8_t *frame, size_t length, uint64_t nowUS, unsigned copies)
    {
        const bool viable =
            copies >= 2 && frame != nullptr && length != 0 &&
            length <= kTxFrameBytes;
        if (!viable)
            return;

        const unsigned slotIndex = next;
        MulticastRepeat &slot = frames[slotIndex];
        if (slot.left != 0)
            ++overwritten;
        next = (next + 1) % kMulticastRepeatFrames;

        slot.left = copies - 1;
        slot.nextUS = nowUS + kMulticastRepeatUS;
        slot.length = static_cast<uint16_t>(length);
        memcpy(slot.bytes, frame, length);
    }

    MulticastRepeat *due(uint64_t nowUS)
    {
        MulticastRepeat *earliest = nullptr;
        for (MulticastRepeat &frame : frames) {
            const bool pending = frame.left != 0;
            const bool reached = nowUS >= frame.nextUS;
            if (!pending || !reached)
                continue;
            if (earliest == nullptr || frame.nextUS < earliest->nextUS)
                earliest = &frame;
        }
        return earliest;
    }

    static void sent(MulticastRepeat &frame, uint64_t nowUS)
    {
        --frame.left;
        frame.nextUS = nowUS + kMulticastRepeatUS;
    }
};

struct TxBurst {
    BurstFrame inFlight[kTxBurstCapacity];
    BurstFrame retry[kTxBurstCapacity];
    unsigned head;
    unsigned count;
    unsigned retryHead;
    unsigned retryCount;

    void reset()
    {
        head = 0;
        count = 0;
        retryHead = 0;
        retryCount = 0;
    }

    bool canSend(unsigned window) const
    {
        const unsigned limit =
            window > kTxBurstCapacity ? kTxBurstCapacity : window;
        return count < limit && retryCount == 0;
    }

    bool push(const uint8_t *frame, size_t length, uint64_t nowUS, uint8_t step,
              bool isRetry = false)
    {
        if (frame == nullptr || length == 0 || length > kTxFrameBytes)
            return false;
        if (count >= kTxBurstCapacity)
            return false;

        BurstFrame &slot = inFlight[(head + count) % kTxBurstCapacity];
        slot.submitUS = nowUS;
        slot.length = static_cast<uint16_t>(length);
        slot.step = step;
        slot.isRetry = isRetry;
        slot.requestedWideRate = false;
        memcpy(slot.bytes, frame, length);
        ++count;
        return true;
    }

    const BurstFrame *front() const
    {
        return count != 0 ? &inFlight[head] : nullptr;
    }

    void markNewestWideRate()
    {
        if (count == 0)
            return;
        inFlight[(head + count - 1) % kTxBurstCapacity].requestedWideRate = true;
    }

    void dropNewest()
    {
        if (count != 0)
            --count;
    }

    void complete(bool ok)
    {
        if (count == 0)
            return;

        const BurstFrame &headFrame = inFlight[head];
        const bool failedRetryable =
            !ok && !headFrame.isRetry && retryCount < kTxBurstCapacity;
        if (failedRetryable) {
            BurstFrame &slot =
                retry[(retryHead + retryCount) % kTxBurstCapacity];
            slot = headFrame;
            ++retryCount;
        }
        head = (head + 1) % kTxBurstCapacity;
        --count;
    }

    bool readyForRetry() const { return count == 0 && retryCount != 0; }

    bool takeRetry(uint8_t *output, size_t capacity, size_t *length)
    {
        if (!readyForRetry() || output == nullptr || length == nullptr)
            return false;

        const BurstFrame &slot = retry[retryHead];
        if (slot.length > capacity)
            return false;

        memcpy(output, slot.bytes, slot.length);
        *length = slot.length;
        retryHead = (retryHead + 1) % kTxBurstCapacity;
        --retryCount;
        return true;
    }
};

}  // namespace AWDL
