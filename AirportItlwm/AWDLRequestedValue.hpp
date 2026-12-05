// Storage for fixed-size, pointer-free AWDL configuration records. Storing a
// request never implies that the radio has applied it.
#pragma once
#include <IOKit/IOReturn.h>

template <typename T>
class AWDLRequestedValue {
public:
    IOReturn set(const T *request)
    {
        // Peer-manager internal records are zero-filled and carry no version
        // (25G241 configure, AWDL_BSSID); user-facing records use version 1.
        if (!request || request->version > 1)
            return kIOReturnBadArgument;

        storedValue = *request;
        storedValue.version = 1;
        storedValid = true;
        return kIOReturnSuccess;
    }

    IOReturn get(T *reply) const
    {
        if (!reply)
            return kIOReturnBadArgument;
        if (!storedValid)
            return kIOReturnNotReady;
        *reply = storedValue;
        return kIOReturnSuccess;
    }

    // Getters macOS calls before any setter need a stable default rather than
    // kIOReturnNotReady, otherwise the caller treats the whole feature as absent.
    IOReturn getOr(T *reply, const T &fallback) const
    {
        if (!reply)
            return kIOReturnBadArgument;
        *reply = storedValid ? storedValue : fallback;
        return kIOReturnSuccess;
    }

private:
    T storedValue = {};
    bool storedValid = false;
};

// Opaque records whose first word is firmware data rather than a version.
// Copying them verbatim keeps the native readback stable without inventing a
// version field that the caller would misinterpret.
template <typename T>
class AWDLOpaqueValue {
public:
    IOReturn set(const T *request)
    {
        if (!request)
            return kIOReturnBadArgument;
        storedValue = *request;
        storedValid = true;
        return kIOReturnSuccess;
    }

    IOReturn get(T *reply) const
    {
        if (!reply)
            return kIOReturnBadArgument;
        if (!storedValid)
            return kIOReturnNotReady;
        *reply = storedValue;
        return kIOReturnSuccess;
    }

    IOReturn getOr(T *reply, const T &fallback) const
    {
        if (!reply)
            return kIOReturnBadArgument;
        *reply = storedValid ? storedValue : fallback;
        return kIOReturnSuccess;
    }

    bool hasValue() const { return storedValid; }

private:
    T storedValue = {};
    bool storedValid = false;
};
