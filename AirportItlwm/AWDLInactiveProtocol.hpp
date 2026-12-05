// Shared disabled-state handling for the kernel interface and host tests.
#pragma once
#include <IOKit/IOReturn.h>

inline IOReturn setInactiveState(const apple80211_awdl_sync_state *data)
{
    if (data == nullptr)
        return kIOReturnBadArgument;

    const bool versionOk = data->version <= APPLE80211_VERSION;
    const bool rangeOk = data->state >= 1 && data->state <= 3;
    if (!versionOk || !rangeOk)
        return kIOReturnBadArgument;

    // Native configure maps DISABLE to state 1. The inactive transport may
    // acknowledge that value without doing anything; other states need real radio work.
    if (data->state == 1)
        return kIOReturnSuccess;
    return kIOReturnUnsupported;
}

inline IOReturn getInactiveState(apple80211_awdl_sync_state *data)
{
    if (data == nullptr)
        return kIOReturnBadArgument;

    *data = {};
    data->version = APPLE80211_VERSION;
    data->state = 1;
    return kIOReturnSuccess;
}

// Sync requests issued by Apple's peer manager. With accept off, the behavior
// matches the inactive helpers above. With accept on, each request is stored
// and replayed so reads match writes. Acceptance alone does not mean this
// driver synchronizes, elects, or changes channel.
class AWDLNativeState {
public:
    bool accept = false;

    IOReturn setEnabled(const apple80211_awdl_sync_enabled *data)
    {
        if (data == nullptr)
            return kIOReturnBadArgument;

        const bool versionOk = data->version <= APPLE80211_VERSION;
        const bool rangeOk = data->enabled <= 1;
        if (!versionOk || !rangeOk)
            return kIOReturnBadArgument;

        if (data->enabled != 0 && !accept)
            return kIOReturnUnsupported;

        enabled = data->enabled != 0;
        return kIOReturnSuccess;
    }

    IOReturn getEnabled(apple80211_awdl_sync_enabled *data) const
    {
        if (data == nullptr)
            return kIOReturnBadArgument;

        *data = {};
        data->version = APPLE80211_VERSION;
        data->enabled = enabled ? 1 : 0;
        return kIOReturnSuccess;
    }

    IOReturn setState(const apple80211_awdl_sync_state *data)
    {
        const IOReturn result = setInactiveState(data);
        if (result == kIOReturnBadArgument)
            return result;
        if (result == kIOReturnUnsupported && !accept)
            return result;

        state = data->state;
        return kIOReturnSuccess;
    }

    IOReturn getState(apple80211_awdl_sync_state *data) const
    {
        const IOReturn result = getInactiveState(data);
        if (result == kIOReturnSuccess)
            data->state = state;
        return result;
    }

private:
    bool enabled = false;
    uint32_t state = 1;
};

class AWDLFrameTemplate {
public:
    // Driver-owned storage cap derived from the legacy path. Tahoe's observed
    // length/pointer fields do not establish this as a maximum.
    static constexpr size_t capacity = 0x724;

    IOReturn set(const void *payload, size_t length)
    {
        const bool lengthOk = length <= capacity;
        const bool pointerOk = length == 0 || payload != nullptr;
        if (!lengthOk || !pointerOk)
            return kIOReturnBadArgument;

        const uint8_t *source = static_cast<const uint8_t *>(payload);
        for (size_t index = 0; index < length; ++index)
            storage[index] = source[index];
        for (size_t index = length; index < storedLength; ++index)
            storage[index] = 0;
        storedLength = length;
        return kIOReturnSuccess;
    }

    size_t size() const { return storedLength; }

    // The caller serializes access, including this copy and later updates.
    IOReturn copy(void *destination, size_t available) const
    {
        const bool spaceOk = available >= storedLength;
        const bool pointerOk = storedLength == 0 || destination != nullptr;
        if (!spaceOk || !pointerOk)
            return kIOReturnNoSpace;

        uint8_t *target = static_cast<uint8_t *>(destination);
        for (size_t index = 0; index < storedLength; ++index)
            target[index] = storage[index];
        return kIOReturnSuccess;
    }

private:
    uint8_t storage[capacity] = {};
    size_t storedLength = 0;
};
