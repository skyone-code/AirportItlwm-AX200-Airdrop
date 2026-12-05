//
//  IOPCIEDeviceWrapper.cpp
//  AirportItlwm
//
//  PCI wrapper implementation.
//

#include "Apple80211.h"
#include "IOPCIEDeviceWrapper.hpp"

#include "ItlIwm.hpp"
#include "ItlIwn.hpp"
#include "ItlIwx.hpp"

#define super IOService
OSDefineMetaClassAndStructors(IOPCIEDeviceWrapper, IOService);

namespace {

constexpr UInt8 kMsiCapId = 0x05;
constexpr UInt8 kMsixCapId = 0x11;
constexpr UInt8 kCapControl = 2;
constexpr UInt16 kMsiEnable = 0x0001;
constexpr UInt16 kMsixEnable = 0x8000;

IOPMPowerState gPowerStates[] = {
    {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {1, kIOPMDeviceUsable, kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0},
};

// Only one controller may own the shared work loop and command gate.
volatile UInt32 gCardOwner = 0;

void setMsiEnabled(IOPCIDevice *pci, UInt8 offset, bool enabled)
{
    UInt16 value = pci->configRead16(offset + kCapControl);
    value &= ~kMsiEnable;
    if (enabled)
        value |= kMsiEnable;
    pci->configWrite16(offset + kCapControl, value);
}

void patchMsixControl(IOPCIDevice *pci, UInt8 offset, UInt16 clearBits, UInt16 setBits)
{
    UInt16 value = pci->configRead16(offset + kCapControl);
    value = (value & ~clearBits) | setBits;
    pci->configWrite16(offset + kCapControl, value);
}

bool publishBuiltInFlag(IOService *owner)
{
    UInt8 flag = 0;
    OSData *data = OSData::withBytes(&flag, sizeof(flag));
    if (!data)
        return false;
    owner->setProperty("built-in", data);
    data->release();
    return true;
}

} // namespace

extern IOWorkLoop *_fWorkloop;

IOWorkLoop *IOPCIEDeviceWrapper::getWorkLoop() const
{
    return _fWorkloop;
}

bool IOPCIEDeviceWrapper::claimCard()
{
    if (cardClaimed)
        return true;
    const bool took = OSCompareAndSwap(0, 1, &gCardOwner);
    if (!took) {
        XYLog("%s: another Intel Wi-Fi card is already in use; this driver runs one card only\n", __FUNCTION__);
        return false;
    }
    cardClaimed = true;
    return true;
}

void IOPCIEDeviceWrapper::releaseCard()
{
    if (!cardClaimed)
        return;
    cardClaimed = false;
    OSCompareAndSwap(1, 0, &gCardOwner);
}

ItlHalService *IOPCIEDeviceWrapper::makeHal(Family family)
{
    switch (family) {
        case kFamilyIwx:
            return static_cast<ItlHalService *>(new ItlIwx);
        case kFamilyIwm:
            return static_cast<ItlHalService *>(new ItlIwm);
        case kFamilyIwn:
            return static_cast<ItlHalService *>(new ItlIwn);
        default:
            return nullptr;
    }
}

IOService *IOPCIEDeviceWrapper::probe(IOService *provider, SInt32 *score)
{
    XYLog("%s\n", __PRETTY_FUNCTION__);
    super::probe(provider, score);

    IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, provider);
    if (pci == nullptr)
        return nullptr;

    auto detect = [&]() -> Family {
        if (ItlIwx::iwx_match(pci))
            return kFamilyIwx;
        if (ItlIwm::iwm_match(pci))
            return kFamilyIwm;
        if (ItlIwn::iwn_match(pci))
            return kFamilyIwn;
        return kFamilyNone;
    };
    const Family family = detect();
    if (family == kFamilyNone)
        return nullptr;

    XYLog("%s Found\n", __FUNCTION__);
    if (!claimCard())
        return nullptr;

    cardFamily = family;
    if (fHalService == nullptr)
        fHalService = makeHal(family);

    UInt8 msixOffset = 0;
    UInt8 msiOffset = 0;
    pci->findPCICapability(kMsixCapId, &msixOffset);
    pci->findPCICapability(kMsiCapId, &msiOffset);

    // The capability lookup stores the config-space offset in the output argument. Using the
    // boolean return value as an offset writes to the wrong register, so the enable bits below
    // operate on the returned offsets.
    const bool hasMsix = msixOffset != 0;
    const bool hasMsi = msiOffset != 0;
    if (fHalService == nullptr || (!hasMsi && !hasMsix)) {
        XYLog("%s %s\n", __FUNCTION__, fHalService ? "No MSI cap" : "no memory");
        OSSafeReleaseNULL(fHalService);
        releaseCard();
        return nullptr;
    }

    if (hasMsix)
        patchMsixControl(pci, msixOffset, kMsixEnable, 0);
    if (hasMsi)
        setMsiEnabled(pci, msiOffset, true);

    pciNub = pci;
    return this;
}

ItlHalService *IOPCIEDeviceWrapper::halForStart()
{
    ItlHalService *hal = fHalService;
    if (hal != nullptr && hal->isShutDown()) {
        OSSafeReleaseNULL(fHalService);
        hal = makeHal(cardFamily);
        fHalService = hal;
    }
    return fHalService;
}

bool IOPCIEDeviceWrapper::start(IOService *provider)
{
    XYLog("%s\n", __PRETTY_FUNCTION__);
    _fWorkloop = IO80211WorkQueue::workQueue();

    if (!super::start(provider))
        return false;

    IOLog("%s::super start succeed\n", getName());
    publishBuiltInFlag(this);

    PMinit();
    registerPowerDriver(this, gPowerStates, 2);
    provider->joinPMtree(this);
    registerService();
    return true;
}

void IOPCIEDeviceWrapper::stop(IOService *provider)
{
    XYLog("%s\n", __PRETTY_FUNCTION__);
    PMstop();
    super::stop(provider);
}

void IOPCIEDeviceWrapper::free()
{
    OSSafeReleaseNULL(fHalService);
    releaseCard();
    super::free();
}

IOReturn IOPCIEDeviceWrapper::setPowerState(unsigned long state, IOService *device)
{
    return IOPMAckImplied;
}
