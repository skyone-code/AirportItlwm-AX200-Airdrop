//
//  WCL.cpp
//  AirportItlwm
//
//  Created by laobamac on 2026/10/1.
//  Copyright © 2026 laobamac. All rights reserved.
//

#ifdef AIRPORT_WCL
#include "../AirportItlwmV2.hpp"
#include "../AirportItlwmSkywalkInterface.hpp"
#include <kern/thread_call.h>
#include <kern/clock.h>
#include <net80211/ieee80211_node.h>
#include <net80211/ieee80211_ioctl.h>
#include <net80211/ieee80211_priv.h>
#include <crypto/sha1.h>
#include <WCLScanDiag.hpp>
#include "../AirportItlwmDiag.h"

extern IOCommandGate *_fCommandGate;

namespace
{
struct WCLTraceEntry
{
    uint32_t ms;
    uint32_t id;
    uint32_t a;
    uint32_t b;
    char kind;
};
WCLTraceEntry wclTrace[64];
volatile UInt32 wclTraceNext;
volatile UInt32 wclTraceVersion;

const char *wclMessageName(uint32_t id)
{
    switch (id)
    {
    case AirportWCL::FirstBeacon:
        return "FirstBeacon";
    case AirportWCL::ConnectComplete:
        return "ConnectComplete";
    case AirportWCL::JoinAbortComplete:
        return "JoinAbortComplete";
    case AirportWCL::ResetInterface:
        return "ResetInterface";
    case AirportWCL::DriverAvailable:
        return "DriverAvailable";
    case AirportWCL::AssocComplete:
        return "AssocComplete";
    case AirportWCL::LinkStatus:
        return "LinkStatus";
    case AirportWCL::Deauth:
        return "Deauth";
    case AirportWCL::ScanDone:
        return "ScanDone";
    default:
        return nullptr;
    }
}

inline void copySpan(void *dst, const void *src, size_t n)
{
    const uint8_t *s = static_cast<const uint8_t *>(src);
    uint8_t *d = static_cast<uint8_t *>(dst);
    while (n > 0)
    {
        *d++ = *s++;
        --n;
    }
}
} // namespace

void itlWCLTrace(char kind, uint32_t id, uint32_t a, uint32_t b)
{
    uint64_t now = 0, ns = 0;
    clock_get_uptime(&now);
    absolutetime_to_nanoseconds(now, &ns);
    const UInt32 slot =
        OSIncrementAtomic(reinterpret_cast<volatile SInt32 *>(&wclTraceNext)) & 63;
    wclTrace[slot] = {uint32_t(ns / 1000000), id, a, b, kind};
    OSIncrementAtomic(reinterpret_cast<volatile SInt32 *>(&wclTraceVersion));
}

// -awdlscandiag (WCLScanDiag.hpp): current scan plus recent completed scans. iwx_rx_frame counts
// frames heard during a scan, publishWCLBeacon counts results sent to macOS, finishWCLScan
// publishes ItlwmScanDiag.
uint32_t itlAwdlSchedMask();
AWDL::ScanDiag itlScanDiag;
bool itlScanDiagOn;

static uint64_t uptimeNanoseconds()
{
    uint64_t now = 0;
    clock_get_uptime(&now);
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(now, &ns);
    return ns;
}

static uint32_t wclUptimeMs()
{
    return uint32_t(uptimeNanoseconds() / 1000000);
}

// Oldest first. Returns false when nothing changed since *version.
bool itlWCLTraceText(char *out, size_t size, uint32_t *version)
{
    const UInt32 current = wclTraceVersion;
    auto noOutput = [&]() -> bool { return out == nullptr || size == 0; };
    auto unchanged = [&]() -> bool { return version != nullptr && *version == current; };
    if (noOutput() || unchanged())
        return false;
    if (version != nullptr)
        *version = current;

    const UInt32 next = wclTraceNext;
    const UInt32 count = next < 64 ? next : 64;
    size_t used = 0;
    out[0] = '\0';

    UInt32 cursor = next >= count ? next - count : next + 64 - count;
    UInt32 i = 0;
    while (i < count && used + 1 < size)
    {
        const WCLTraceEntry &e = wclTrace[cursor];
        cursor = (cursor + 1) & 63;
        const bool named = e.kind == '>';
        const char *name = named ? wclMessageName(e.id) : nullptr;
        const char *sep = used ? "; " : "";
        int n;
        if (named)
            n = snprintf(out + used, size - used, "%s%u.%03u >%s %x", sep,
                         e.ms / 1000, e.ms % 1000, name, e.a);
        else
            n = snprintf(out + used, size - used, "%s%u.%03u %c%u %x %x", sep,
                         e.ms / 1000, e.ms % 1000, e.kind, e.id, e.a, e.b);
        if (n < 0)
            break;
        const size_t room = size - used;
        used += size_t(n) < room ? size_t(n) : room - 1;
        ++i;
    }
    return true;
}

// All WCL messages pass here; scan results and link-quality updates are too frequent to trace.
void AirportItlwmSkywalkInterface::wclPost(uint32_t id, void *data, unsigned long length, bool flag)
{
    const bool traceable = id != AirportWCL::ScanResult && id != AirportWCL::LqmUpdate;
    auto firstWord = [&]() -> uint32_t {
        uint32_t word = 0;
        if (data == nullptr)
            return 0;
        if (length >= 4)
            copySpan(&word, data, 4);
        else if (length >= 2)
            copySpan(&word, data, 2);
        return word;
    };
    if (traceable)
        itlWCLTrace('>', id, firstWord(), uint32_t(length));
    instance->postMessage(this, id, data, length, flag);
}

struct AirportItlwmSkywalkInterface::CountryUpdate
{
    AirportItlwmSkywalkInterface *interface;
    AirportItlwm *controller;
    IOCommandGate *gate;
    IO80211WorkQueue *queue;
    thread_call_t call;
};

void AirportItlwmSkywalkInterface::deferWCLCountryUpdate()
{
    auto queue = instance->getWorkQueue();
    if (wclStopping || !_fCommandGate || !queue)
        return;
    auto update = static_cast<CountryUpdate *>(IOMalloc(sizeof(CountryUpdate)));
    if (!update)
        return;
    update->call = thread_call_allocate(wclCountryUpdateThread, update);
    if (!update->call)
    {
        IOFree(update, sizeof(*update));
        return;
    }
    update->interface = this;
    update->controller = instance;
    update->gate = _fCommandGate;
    update->queue = queue;
    retain();
    instance->retain();
    update->gate->retain();
    queue->retain();
    thread_call_enter(update->call);
}

void AirportItlwmSkywalkInterface::wclCountryUpdateThread(void *arg, void *)
{
    auto update = static_cast<CountryUpdate *>(arg);
    // Native country notifications synchronously query WCL. Holding the gate
    // is necessary, but executing on the driver's workloop thread is forbidden.
    // While the interface is shutting down, the framework may hold the gate
    // and wait for the driver to finish, so the notification is dropped
    // rather than waiting.
    if (update->interface->wclStopping == false)
        update->gate->runAction(wclCountryUpdateGated, update);
    thread_call_free(update->call);
    OSObject *refs[] = {update->interface, update->controller, update->gate, update->queue};
    for (unsigned k = 0; k < 4; ++k)
        refs[k]->release();
    IOFree(update, sizeof(*update));
}

IOReturn AirportItlwmSkywalkInterface::wclCountryUpdateGated(OSObject *, void *arg, void *, void *,
                                                             void *)
{
    auto update = static_cast<CountryUpdate *>(arg);
    if (update->interface->wclStopping)
        return kIOReturnNotReady;
    if (!update->queue->inGate() || update->queue->onThread())
        return kIOReturnNotPermitted;
    update->interface->postMessage(APPLE80211_M_COUNTRY_CODE_CHANGED, nullptr, 0, false);
    return kIOReturnSuccess;
}

bool AirportItlwmSkywalkInterface::initWCL()
{
    joinTimer = IOTimerEventSource::timerEventSource(this, wclJoinTimeout);
    if (!joinTimer)
        return false;
    if (instance->getWorkQueue()->addEventSource(joinTimer) != kIOReturnSuccess)
        return false;
    scanDeferTimer = IOTimerEventSource::timerEventSource(this, wclScanDeferTimeout);
    if (!scanDeferTimer)
        return false;
    return instance->getWorkQueue()->addEventSource(scanDeferTimer) == kIOReturnSuccess;
}

bool AirportItlwmSkywalkInterface::canUseCommandGate() const
{
    return !wclStopping && _fCommandGate;
}

void AirportItlwmSkywalkInterface::stopWCL()
{
    // The flag is set before acquiring the gate: a request arriving while
    // stop runs must fail immediately, because the framework holds the gate
    // while tearing down the interface and waits for the driver in return.
    //
    wclStopping = true;
    // Pending country tasks must observe shutdown under the same gate.
    if (_fCommandGate)
        _fCommandGate->runAction(stopWCLGated, this);
    if (joinTimer)
    {
        joinTimer->cancelTimeout();
        if (joinTimer->getWorkLoop())
            joinTimer->getWorkLoop()->removeEventSource(joinTimer);
        OSSafeReleaseNULL(joinTimer);
    }
    if (scanSource)
        scanSource->cancelTimeout();
    if (scanDeferTimer)
    {
        scanDeferTimer->cancelTimeout();
        if (scanDeferTimer->getWorkLoop())
            scanDeferTimer->getWorkLoop()->removeEventSource(scanDeferTimer);
        OSSafeReleaseNULL(scanDeferTimer);
    }
    scanPending = joinPending = false;
    scanDeferred = false;
    scanDeferTries = 0;
    explicit_bzero(&deferredScan, sizeof(deferredScan));
    legacyScanPending = false;
    legacyScanOnly = false;
    legacyScanStarting = false;
    joinDeferred = false;
    explicit_bzero(&deferredJoin, sizeof(deferredJoin));
    if (fHalService)
    {
        ieee80211com *ic = fHalService->get80211Controller();
        ic->ic_wcl_join_requested = false;
        ic->ic_wcl_scan_requested = false;
        ic->ic_wcl_scan_active = false;
        ic->ic_wcl_scan_type = 0;
        ic->ic_wcl_scan_ssid_length = 0;
        ic->ic_wcl_scan_channel_count = 0;
        explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
    }
}

IOReturn AirportItlwmSkywalkInterface::stopWCLGated(OSObject *, void *arg, void *, void *, void *)
{
    auto self = static_cast<AirportItlwmSkywalkInterface *>(arg);
    self->portAuthorized = false;
    self->updateWCLLinkQuality(true);
    self->wclStopping = true;
    return kIOReturnSuccess;
}

void AirportItlwmSkywalkInterface::updateWCLLinkQuality(bool force)
{
    if (_fCommandGate)
        _fCommandGate->runAction(updateWCLLinkQualityGated, this,
                                 reinterpret_cast<void *>(uintptr_t(force)));
}

IOReturn AirportItlwmSkywalkInterface::updateWCLLinkQualityGated(OSObject *, void *arg0, void *arg1,
                                                                 void *, void *)
{
    auto self = static_cast<AirportItlwmSkywalkInterface *>(arg0);
    if (self->wclStopping || !self->fHalService)
        return kIOReturnNotReady;
    auto queue = self->instance->getWorkQueue();
    if (!queue || !queue->inGate())
        return kIOReturnNotPermitted;
    auto interface = self->mExpansionData ? self->getBSDInterface() : nullptr;
    if (!interface)
    {
        self->wclLinkQualityInterface = nullptr;
        self->wclReportedLinkQuality = -2;
        return kIOReturnNotReady;
    }
    auto ic = self->fHalService->get80211Controller();
    int quality = -2;
    if (self->portAuthorized && self->linkState() == kIO80211NetworkLinkUp &&
        (ifnet_flags(interface) & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING) && ic &&
        ic->ic_state == IEEE80211_S_RUN && ic->ic_bss &&
        IEEE80211_ADDR_EQ(ic->ic_bss->ni_bssid, self->joinBSSID))
    {
        int rssi = IWM_MIN_DBM + ic->ic_bss->ni_rssi;
        quality = rssi >= -70 ? 100 : (rssi >= -85 ? 50 : 20);
    }
    if (arg1 || quality != self->wclReportedLinkQuality ||
        interface != self->wclLinkQualityInterface)
    {
        self->setLQM(static_cast<unsigned long long>(static_cast<long long>(quality)));
        self->wclReportedLinkQuality = quality;
        self->wclLinkQualityInterface = interface;
    }
    return kIOReturnSuccess;
}

void AirportItlwmSkywalkInterface::free()
{
    if (joinTimer)
        stopWCL();
    IO80211InfraProtocol::free();
}

IOReturn AirportItlwmSkywalkInterface::wclCommand(OSObject *owner, void *a0, void *a1, void *a2,
                                                  void *)
{
    // Trace join, scan, leave, key and lifecycle commands; channel, counter and BSS copies are
    // polled.
    const uintptr_t command = uintptr_t(a1);
    const IOReturn result = wclCommandBody(owner, a0, a1, a2);
    const bool traceable = command <= 4 || (command >= 8 && command <= 12);
    if (traceable)
    {
        const uint32_t extra = command == 12 ? uint32_t(uintptr_t(a2)) : 0;
        itlWCLTrace('<', uint32_t(command), uint32_t(result), extra);
    }
    return result;
}

IOReturn AirportItlwmSkywalkInterface::cmdCountActiveChannels(AirportItlwmSkywalkInterface *self,
                                                                 void *a2)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    auto *count = (unsigned long *)a2;
    unsigned active = 0;
    for (unsigned probe = 1; probe <= IEEE80211_CHAN_MAX; ++probe)
    {
        const ieee80211_channel *channel = &ic->ic_channels[probe];
        if (isset(ic->ic_chan_active, probe) != 0 && channel->ic_freq != 0)
            ++active;
    }
    *count = active;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::cmdFillChannelInfo(AirportItlwmSkywalkInterface *self,
                                                           void *a2)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    auto info = (AirportWCL::ChannelInfo *)a2;
    bzero(info, sizeof(*info));
    auto fillEntry = [&](AirportWCL::ChannelEntry &entry, unsigned probe,
                         const ieee80211_channel *channel) {
        uint8_t flags = 0;
        if (channel->ic_flags & IEEE80211_CHAN_DFS)
            flags |= 2;
        if (channel->ic_flags & IEEE80211_CHAN_PASSIVE)
            flags |= 4;
        entry.channel = probe;
        entry.channelSpec =
            uint16_t(probe | (IEEE80211_IS_CHAN_5GHZ(channel) ? 0xd000 : 0x1000));
        entry.flags = flags;
    };
    unsigned probe = 1;
    while (probe <= IEEE80211_CHAN_MAX && info->count < 400)
    {
        const ieee80211_channel *channel = &ic->ic_channels[probe];
        if (isset(ic->ic_chan_active, probe) != 0 && channel->ic_freq != 0)
            fillEntry(info->channels[info->count++], probe, channel);
        ++probe;
    }
    apple80211_country_code_data country = {};
    if (self->instance->getCOUNTRY_CODE((OSObject *)self, &country) == kIOReturnSuccess)
        copySpan(info->country, country.cc, 3);
    // Diagnostic (#22): the compact per-channel record this path hands to IO80211. Channel 153 is
    // the one its isValidChannel check keeps rejecting, so its channelSpec and flags byte are
    // recorded verbatim next to the apple80211_channels_info dump.
    static uint32_t wclProbeCalls;
    char line[160];
    size_t used = snprintf(line, sizeof(line), "#%u n=%u", ++wclProbeCalls, info->count);
    for (uint16_t i = 0; i < info->count; ++i) {
        const uint8_t ch = info->channels[i].channel;
        if (ch != 149 && ch != 153)
            continue;
        if (used + 40 >= sizeof(line))
            break;
        used += snprintf(line + used, sizeof(line) - used, " ch%u@%u spec=%x fl=%x", ch, i,
                         info->channels[i].channelSpec, info->channels[i].flags);
    }
    ITL_DIAG(self->setProperty("ItlwmWCLChanProbe", line));
    return info->count ? kIOReturnSuccess : kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::cmdCopyStoredBss(AirportItlwmSkywalkInterface *self,
                                                        void *a2, bool beacon)
{
    const bool valid =
        beacon ? (self->wclBssValid && self->wclAssociatedBeacons) : self->wclBssValid;
    if (a2 && valid)
    {
        if (beacon)
            copySpan(a2, &self->wclBeaconInfo, sizeof(self->wclBeaconInfo));
        else
            copySpan(a2, &self->wclBssInfo, sizeof(self->wclBssInfo));
        return kIOReturnSuccess;
    }
    return kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::wclCommandBody(OSObject *, void *a0, void *a1, void *a2)
{
    auto self = reinterpret_cast<AirportItlwmSkywalkInterface *>(a0);
    if (self == nullptr || self->wclStopping)
        return kIOReturnNotReady;

    const uintptr_t command = uintptr_t(a1);
    IOReturn rc = kIOReturnUnsupported;

    switch (command)
    {
    case 18:
        self->publishEarlyBssid();
        rc = kIOReturnSuccess;
        break;

    case 13:
        rc = self->copyWCLChannels(a2);
        break;

    case 16:
        rc = cmdCountActiveChannels(self, a2);
        break;

    case 17:
        rc = cmdFillChannelInfo(self, a2);
        break;

    case 14:
        rc = self->copyWCLTrafficCounters(a2);
        break;

    case 15:
        rc = self->fHalService->setScanHomeAwayTime(
            AirportWCL::read32((const uint8_t *)a2));
        break;

    case 12:
        self->handleWCLEvent(int(uintptr_t(a2)), nullptr);
        rc = kIOReturnSuccess;
        break;

    case 11:
        self->clearWCLPMKSA();
        rc = kIOReturnSuccess;
        break;

    case 8:
        rc = self->installWCLKey((apple80211_key *)a2);
        break;

    case 9:
        rc = self->accessWCLRSN((apple80211_rsn_ie_data *)a2, true);
        break;

    case 10:
        rc = self->accessWCLRSN((apple80211_rsn_ie_data *)a2, false);
        break;

    case 0:
        rc = self->beginWCLScan((apple80211ScanRequest *)a2);
        break;

    case 1:
        rc = self->beginWCLJoin((apple80211AssocCandidates *)a2);
        break;

    case 2:
        rc = self->abortWCLJoin();
        break;

    case 3:
        rc = self->leaveWCLNetwork();
        break;

    case 6:
        rc = self->copyWCLExtendedBss(a2);
        break;

    case 7:
        rc = cmdCopyStoredBss(self, a2, true);
        break;

    case 5:
        rc = cmdCopyStoredBss(self, a2, false);
        break;

    case 4:
        self->finishWCLScan(kIOReturnAborted);
        rc = kIOReturnSuccess;
        break;

    default:
        break;
    }
    return rc;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_SCAN_REQ(apple80211ScanRequest *request)
{
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, nullptr, request);
    return kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_SCAN_ABORT(void *)
{
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(4));
    return kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_ASSOCIATE(apple80211AssocCandidates *request)
{
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(1), request);
    return kIOReturnNotReady;
}

#if __IO80211_TARGET == __MAC_15_2
IOReturn AirportItlwmSkywalkInterface::setWCL_JOIN_ABORT(void *)
#else
IOReturn AirportItlwmSkywalkInterface::setWCL_JOIN_ABORT(apple80211_wcl_abort_join *)
#endif
{
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(2));
    return kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_LEAVE_NETWORK(apple80211_leave_network *)
{
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(3));
    return kIOReturnNotReady;
}

// Scan diagnostic (#20, #24, #34: scans end with results=0 while beacons arrive). Counts where each
// request ends, published as ItlwmScanStats; ItlwmScanLast records the latest refusal or
// completion.
static struct
{
    uint32_t requests, accepted, badArg, notReady, busyPending, busyJoin, busyBgscan, busyAuth,
        noChannel, bgscanFailed, stateError, doneEvents, doneSkipped, completedOk, completedTimeout,
        beaconsWhilePending;
} wclScanStats;

static void wclScanPublish(IOService *service, const char *last)
{
    const auto &s = wclScanStats;
    char text[200];
    snprintf(text, sizeof(text),
             "req=%u ok=%u badarg=%u notready=%u busy=%u/%u/%u/%u nochan=%u bgfail=%u stateerr=%u "
             "done=%u "
             "skipped=%u completed=%u timeout=%u beacons=%u",
             s.requests, s.accepted, s.badArg, s.notReady, s.busyPending, s.busyJoin,
             s.busyBgscan, s.busyAuth, s.noChannel, s.bgscanFailed, s.stateError, s.doneEvents,
             s.doneSkipped, s.completedOk, s.completedTimeout, s.beaconsWhilePending);
    ITL_DIAG(service->setProperty("ItlwmScanStats", text));
    if (last != nullptr)
        ITL_DIAG(service->setProperty("ItlwmScanLast", last));
}
static uint32_t wclScanPreempts, wclFastLaneRequests;

IOReturn AirportItlwmSkywalkInterface::beginWCLScan(apple80211ScanRequest *request)
{
    ++wclScanStats.requests;
    const IOReturn result = startWCLScan(request);
    ieee80211com *ic = fHalService->get80211Controller();
    char last[96];
    snprintf(last, sizeof(last), "request #%u -> 0x%x, state %d, pending %d, join %d, bgscan %d",
             wclScanStats.requests, result, ic->ic_state, scanPending, joinPending,
             (ic->ic_flags & IEEE80211_F_BGSCAN) ? 1 : 0);
    wclScanPublish(instance, last);
    return result;
}

IOReturn AirportItlwmSkywalkInterface::startWCLScan(apple80211ScanRequest *request)
{
    AirportWCL::ScanRequest scan;
    if (AirportWCL::decodeScan(request, 0x1550, scan))
        return startWCLScan(scan);
    ++wclScanStats.badArg;
    return kIOReturnBadArgument;
}

void AirportItlwmSkywalkInterface::scanLogRequest(AirportItlwmSkywalkInterface *self,
                                                  const AirportWCL::ScanRequest &scan)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    // Keep the request tuple in the registry and in the system log; the SSID
    // may only exist in the SCAN_REQ list, so its origin is logged too.
    char ssidText[33] = {};
    if (scan.ssidLength != 0)
        memcpy(ssidText, scan.ssid, scan.ssidLength);
    char requestText[160];
    snprintf(requestText, sizeof(requestText), "type=%u ssidLen=%u ssidOff=0x%x chN=%u state=%d",
             scan.type, scan.ssidLength, scan.ssidOffset, scan.channelCount, ic->ic_state);
    ITL_DIAG(self->instance->setProperty("ItlwmWCLScanRequest", requestText));
    IOLog("AirportItlwm: WCL scan type=%u ssid_len=%u@0x%x ssid=%s channels=%u state=%d\n",
          scan.type, scan.ssidLength, scan.ssidOffset, ssidText, scan.channelCount, ic->ic_state);
}

IOReturn AirportItlwmSkywalkInterface::scanCheckEligible(AirportItlwmSkywalkInterface *self,
                                                         const AirportWCL::ScanRequest &scan,
                                                         bool &preempt)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    auto ifaceUp = [&]() -> bool {
        return (ic->ic_if.if_flags & IFF_RUNNING) != 0;
    };
    auto hasUsableChannel = [&]() -> bool {
        if (scan.channelCount == 0)
            return true;
        unsigned channel = 1;
        while (channel <= IEEE80211_CHAN_MAX)
        {
            if (ic->ic_channels[channel].ic_flags &&
                AirportWCL::scanChannelSelected(scan.channels, true, channel))
                return true;
            ++channel;
        }
        return false;
    };

    if (!ifaceUp())
    {
        ++wclScanStats.notReady;
        return kIOReturnNotReady;
    }
    // A request arriving during our unassociated scan replaces it, as AppleBCMWLANScanAdapter does
    // ("Event scan is in progress, aborting...", "scan aborted by another scan"). Rejecting it
    // (tmpErr) broke Instant Hotspot: airportd's directed scan for the phone network was refused
    // ten times in a row during auto-join's 38-channel scan, and the join gave up (2026-11-13
    // 10:36).
    preempt = self->scanPending && !self->joinPending && ic->ic_state == IEEE80211_S_SCAN;

    if (!preempt && (self->scanPending || self->joinPending || (ic->ic_flags & IEEE80211_F_BGSCAN)))
    {
        if (self->scanPending)
            ++wclScanStats.busyPending;
        else if (self->joinPending)
            ++wclScanStats.busyJoin;
        else
            ++wclScanStats.busyBgscan;
        return kIOReturnBusy;
    }
    if (ic->ic_state == IEEE80211_S_AUTH || ic->ic_state == IEEE80211_S_ASSOC)
    {
        ++wclScanStats.busyAuth;
        return kIOReturnBusy;
    }
    if (!hasUsableChannel())
    {
        ++wclScanStats.noChannel;
        return kIOReturnUnsupported;
    }
    return kIOReturnSuccess;
}

void AirportItlwmSkywalkInterface::scanCommitTuple(AirportItlwmSkywalkInterface *self,
                                                    const AirportWCL::ScanRequest &scan)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    ic->ic_wcl_scan_requested = true;
    ic->ic_wcl_scan_active = scan.type != 2;
    ic->ic_wcl_scan_type = scan.type;
    ic->ic_wcl_scan_ssid_length = scan.type == 2 ? 0 : scan.ssidLength;
    memcpy(ic->ic_wcl_scan_ssid, scan.ssid, sizeof(scan.ssid));
    ic->ic_wcl_scan_restricted = scan.channelCount != 0;
    ic->ic_wcl_scan_channel_count = uint8_t(scan.channelCount > 32 ? 32 : scan.channelCount);
    memcpy(ic->ic_wcl_scan_channels, scan.channels, sizeof(scan.channels));
    // A framework sweep carries its own channel table. Any join channel left behind belongs to a
    // join that is not in flight, and must not narrow this sweep to one channel.
    if (!ic->ic_wcl_join_requested) {
        ic->ic_join_chan = 0;
        ic->ic_join_chan_retries = 0;
    }
    self->scanSource->setTimeoutMS(20000);
}

IOReturn AirportItlwmSkywalkInterface::scanActivate(AirportItlwmSkywalkInterface *self,
                                                    const AirportWCL::ScanRequest &scan, bool preempt)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    auto dropPending = [&]() {
        self->scanPending = false;
        ic->ic_wcl_scan_requested = false;
        ic->ic_wcl_scan_active = false;
        ic->ic_wcl_scan_type = 0;
        ic->ic_wcl_scan_ssid_length = 0;
        ic->ic_wcl_scan_channel_count = 0;
        self->scanSource->cancelTimeout();
    };

    if (preempt)
    {
        self->finishWCLScan(kIOReturnAborted);
        ITL_DIAG(self->instance->setProperty("ItlwmWCLScanPreempts", ++wclScanPreempts, 32));
    }
    self->scanPending = true;
    self->scanCompleted = false;
    // The current pass may already have passed channels the new request needs; they are covered
    // next pass.
    self->scanSkipCompletion = ic->ic_state == IEEE80211_S_SCAN &&
                         (preempt || (scan.type != 2 && scan.ssidLength != 0) ||
                          ic->ic_wcl_scan_ssid_length != 0 || ic->ic_des_esslen != 0);
    scanCommitTuple(self, scan);

    if (ic->ic_state == IEEE80211_S_RUN)
    {
        ieee80211_begin_cache_bgscan(&ic->ic_if);
        if (!(ic->ic_flags & IEEE80211_F_BGSCAN))
        {
            // Preserve reference behavior: complete successfully and let the
            // caller re-read the node cache. Scan telemetry records the miss.
            ++wclScanStats.bgscanFailed;
            self->finishWCLScan(kIOReturnSuccess);
            return kIOReturnSuccess;
        }
    }
    else if (ic->ic_state != IEEE80211_S_SCAN)
    {
        int error = ic->ic_newstate(ic, IEEE80211_S_SCAN, -1);
        if (error)
        {
            dropPending();
            ++wclScanStats.stateError;
            return kIOReturnError;
        }
    }
    else if (!ic->ic_wcl_join_requested && scan.type != 2 && scan.ssidLength != 0)
    {
        // A pass already running used different parameters, usually an
        // undirected auto-join sweep. A hidden hotspot answers only a probe
        // carrying its SSID, so restart now with the name airportd supplied.
        self->scanSkipCompletion = false;
        ieee80211_begin_scan(&ic->ic_if);
    }
    ++wclScanStats.accepted;
    {
        static int8_t wanted =
            -1; // read once: the flag, or awdlsched's diagnostics bit (kItlResDiag)
        if (wanted < 0)
        {
            int dummy = 0;
            wanted = (PE_parse_boot_argn("-awdlscandiag", &dummy, sizeof(dummy)) ||
                      (itlAwdlSchedMask() & 0x2))
                         ? 1
                         : 0;
            itlScanDiagOn = wanted == 1;
        }
        if (itlScanDiagOn)
            itlScanDiag.begin(wclScanStats.requests, scan.type, scan.ssid, scan.ssidLength,
                              scan.channels, scan.channelCount != 0, wclUptimeMs());
    }
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::startWCLScan(AirportWCL::ScanRequest &scan)
{
    scanLogRequest(this, scan);
    ieee80211com *ic = fHalService->get80211Controller();
    // At boot airportd scans before the firmware/private-MAC reconfiguration
    // leaves IFF_RUNNING=0. Returning NotReady there makes airportd declare the
    // driver unavailable and clear its scan cache, so Settings shows no SSIDs
    // until a later manual scan. Hold the request instead and retry below.
    if (!(ic->ic_if.if_flags & IFF_RUNNING))
    {
        if (!scanDeferred)
        {
            deferredScan = scan;
            scanDeferred = true;
            scanDeferTries = 0;
        }
        else
        {
            deferredScan = scan; // newer request supersedes the queued one
        }
        scanPending = true;
        scanCompleted = false;
        if (scanDeferTimer)
            scanDeferTimer->setTimeoutMS(200);
        return kIOReturnSuccess;
    }
    bool preempt = false;
    const IOReturn gate = scanCheckEligible(this, scan, preempt);
    if (gate != kIOReturnSuccess)
        return gate;
    return scanActivate(this, scan, preempt);
}

static void deferLegacyAnswer(IOTimerEventSource *source);

void AirportItlwmSkywalkInterface::finishWCLScan(IOReturn status)
{
    if (!scanPending)
    {
        // A legacy request can be answered directly when no scan was started.
        if (legacyScanPending && !legacyScanStarting)
            finishLegacyScan();
        return;
    }

    const bool tellWCLClient = !legacyScanOnly;
    legacyScanOnly = false;

    ieee80211com *ic = fHalService->get80211Controller();
    auto clearScanState = [&]() {
        scanPending = false;
        scanCompleted = false;
        scanSource->cancelTimeout();
        if (scanDeferTimer)
            scanDeferTimer->cancelTimeout();
        scanDeferred = false;
        scanDeferTries = 0;
        explicit_bzero(&deferredScan, sizeof(deferredScan));
        ic->ic_wcl_scan_requested = false;
        ic->ic_wcl_scan_active = false;
        ic->ic_wcl_scan_type = 0;
        ic->ic_wcl_scan_ssid_length = 0;
        ic->ic_wcl_scan_channel_count = 0;
    };
    clearScanState();

    ++(status == kIOReturnSuccess ? wclScanStats.completedOk : wclScanStats.completedTimeout);

    char summary[64];
    snprintf(summary, sizeof(summary), "scan done 0x%x after request #%u", status,
             wclScanStats.requests);
    wclScanPublish(instance, summary);

    if (itlScanDiagOn)
    {
        itlScanDiag.finish(int32_t(status), wclUptimeMs());
        static char diagnostic[AWDL::ScanDiag::kRing * AWDL::ScanDiag::kLine];
        itlScanDiag.text(diagnostic, sizeof(diagnostic));
        ITL_DIAG(instance->setProperty("ItlwmScanDiag", diagnostic));
    }

    if (tellWCLClient)
        wclPost(AirportWCL::ScanDone, &status, sizeof(status), true);

    if (!legacyScanPending)
        return;
    if (legacyScanStarting)
        deferLegacyAnswer(scanSource); // Still inside SCAN_REQ; answer once userspace waits.
    else
        finishLegacyScan();
}

void AirportItlwmSkywalkInterface::completeWCLScan()
{
    if (wclStopping)
        return;

    if (!scanPending)
    {
        // No scan ran: a pending legacy request is answered from the node cache.
        if (legacyScanPending)
            finishLegacyScan();
        return;
    }

    finishWCLScan(scanCompleted ? kIOReturnSuccess : kIOReturnTimeout);
}

/*
 * SCAN_REQ from IO80211.framework's Apple80211Scan (Instant Hotspot joins and
 * similar): run it as a WCL scan directed at its SSID/channels, then answer
 * the legacy scan-done event. FAST scans, or requests that cannot start, are
 * answered from the node cache after 100 ms.
 */
IOReturn AirportItlwmSkywalkInterface::beginLegacyScan(const void *request)
{
    AirportWCL::ScanRequest scan;
    AirportWCL::decodeLegacyScan(request, scan);

    char ssidText[33] = {};
    if (scan.ssidLength != 0)
        memcpy(ssidText, scan.ssid, scan.ssidLength);
    IOLog("AirportItlwm: legacy scan type=%u ssid_len=%u@0x%x ssid=%s channels=%u wcl_pending=%d "
          "legacy_pending=%d\n",
          scan.type, scan.ssidLength, scan.ssidOffset, ssidText, scan.channelCount,
          scanPending ? 1 : 0, legacyScanPending ? 1 : 0);

    if (wclStopping)
        return kIOReturnNotReady;
    if (legacyScanPending)
    {
        // One pending legacy answer serves every request until it fires.
        return kIOReturnSuccess;
    }

    legacyScanPending = true;

    ieee80211com *ic = fHalService->get80211Controller();
    const bool useCachedFastScan =
        scan.type == APPLE80211_SCAN_TYPE_FAST &&
        ic != nullptr && ic->ic_state == IEEE80211_S_RUN;
    // A directed legacy request must not wait for an unrelated auto-join sweep and
    // then be answered from a cache that never saw the hidden hotspot SSID (#108).
    // Suppress the old scan's cache answer while startWCLScan() preempts it; the
    // pending legacy answer is restored before returning.
    const bool preemptPendingScan = scanPending && !useCachedFastScan;
    if (preemptPendingScan)
        legacyScanPending = false;

    if (instance)
    {
        char state[128];
        snprintf(state, sizeof(state),
                 "type=%u ssid_len=%u state=%d cached_fast=%d pending=%d legacy_pending=%d",
                 scan.type, scan.ssidLength, ic ? ic->ic_state : -1,
                 useCachedFastScan ? 1 : 0, scanPending ? 1 : 0,
                 legacyScanPending ? 1 : 0);
        ITL_DIAG(instance->setProperty("ItlwmLegacyScan", state));
    }

    if (!useCachedFastScan)
    {
        legacyScanOnly = true;
        legacyScanStarting = true;
        const IOReturn startResult = startWCLScan(scan);
        legacyScanStarting = false;
        if (preemptPendingScan)
            legacyScanPending = true;

        if (startResult == kIOReturnSuccess)
            return kIOReturnSuccess;

        legacyScanOnly = false;
        IOLog("AirportItlwm: legacy scan not started (0x%x), answering from the cache\n",
              startResult);
    }

    deferLegacyAnswer(scanSource);
    return kIOReturnSuccess;
}

static void deferLegacyAnswer(IOTimerEventSource *source)
{
    // 100 ms lets Apple80211Scan begin waiting for the event first.
    source->setTimeoutMS(100);
    source->enable();
}

void AirportItlwmSkywalkInterface::finishLegacyScan()
{
    legacyScanPending = false;
    UInt32 payload = 0;
    instance->postMessage(this, APPLE80211_M_SCAN_DONE, &payload, sizeof(payload), true);
}

static bool beaconAcceptable(ieee80211com *ic, const ieee80211_node *node, const uint8_t *ies,
                             size_t length, unsigned &channel)
{
    if (node == nullptr || node->ni_esslen > 32 || !AirportWCL::validIEs(ies, length))
        return false;
    if (!node->ni_chan || node->ni_chan == IEEE80211_CHAN_ANYC)
        return false;
    channel = ieee80211_chan2ieee(ic, node->ni_chan);
    return channel != 0 && channel <= 196;
}

size_t AirportItlwmSkywalkInterface::beaconFillMetadata(AirportItlwmSkywalkInterface *self,
                                                         const ieee80211_node *node,
                                                         const uint8_t *ies, size_t length,
                                                         unsigned channel,
                                                         AirportWCL::BeaconMetadata *metadata)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    // Hidden beacons borrow the name captured from the join request.
    uint32_t ssidLength = node->ni_esslen;
    const uint8_t *ssid = node->ni_essid;
    const bool hiddenMatch = self->wclHasHiddenSsid &&
                             IEEE80211_ADDR_EQ(node->ni_bssid, self->wclHiddenBssid);
    if (ssidLength == 0 && hiddenMatch)
    {
        ssidLength = self->wclHiddenSsidLength;
        ssid = self->wclHiddenSsid;
    }

    metadata->ieLength = uint32_t(length);
    metadata->channel = channel;
    metadata->channelSpec =
        uint16_t(channel | (IEEE80211_IS_CHAN_5GHZ(node->ni_chan) ? 0xd000 : 0x1000));
    metadata->ssidLength = ssidLength;
    copySpan(metadata->ssid, ssid, ssidLength);

    if (itlScanDiagOn && self->scanPending)
        itlScanDiag.notePassed(channel, ssid, ssidLength);

    copySpan(metadata->bssid, node->ni_bssid, 6);
    metadata->rssi = IWM_MIN_DBM + node->ni_rssi;
    metadata->interval = node->ni_intval;
    metadata->capability = node->ni_capinfo;
    metadata->flags = AirportWCL::SSIDPresent | AirportWCL::RSSIValid;
    copySpan(metadata + 1, ies, length);

    if (!ic->ic_wpa3 ||
        !AirportWCL::advertisesSAEH2E(reinterpret_cast<const uint8_t *>(metadata + 1), length))
        metadata->ieLength = uint32_t(AirportWCL::selectWPA2TransitionMode(
            reinterpret_cast<uint8_t *>(metadata + 1), length));

    return sizeof(*metadata) + metadata->ieLength;
}

void AirportItlwmSkywalkInterface::beaconCacheTarget(AirportItlwmSkywalkInterface *self,
                                                     const ieee80211_node *node,
                                                     const AirportWCL::BeaconMetadata *metadata,
                                                     size_t messageSize)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    // Does this beacon belong to the join target? Hidden networks match the
    // remembered hidden BSSID by name.
    auto joinTargetMatch = [&]() -> bool {
        if (IEEE80211_ADDR_EQ(node->ni_bssid, self->joinBSSID))
            return true;
        return self->wclHasHiddenSsid &&
               AirportWCL::sameSsid(ic->ic_des_essid, ic->ic_des_esslen, self->wclHiddenSsid,
                                    self->wclHiddenSsidLength) &&
               IEEE80211_ADDR_EQ(node->ni_bssid, self->wclHiddenBssid);
    };
    const bool bssMatches = joinTargetMatch();

    if ((self->joinPending || self->assocNotified) && bssMatches)
    {
        self->wclBssValid = messageSize <= sizeof(self->wclBssInfo);
        if (self->wclBssValid)
        {
            bzero(self->wclBssInfo, sizeof(self->wclBssInfo));
            copySpan(self->wclBssInfo, metadata, messageSize);
        }
    }
}

void AirportItlwmSkywalkInterface::beaconRememberHidden(AirportItlwmSkywalkInterface *self,
                                                       const ieee80211_node *node,
                                                       const uint8_t *ies, size_t length)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    // Remember a truly hidden network answered by the directed scan.
    auto remembersHidden = [&]() -> bool {
        return ic->ic_wcl_scan_requested && ic->ic_wcl_scan_active &&
               AirportWCL::sameSsid(node->ni_essid, node->ni_esslen, ic->ic_wcl_scan_ssid,
                                    ic->ic_wcl_scan_ssid_length) &&
               AirportWCL::hidesSsid(ies, length) &&
               !AirportWCL::zeroAddress(node->ni_bssid);
    };
    if (remembersHidden())
    {
        copySpan(self->wclHiddenSsid, ic->ic_wcl_scan_ssid, ic->ic_wcl_scan_ssid_length);
        self->wclHiddenSsidLength = ic->ic_wcl_scan_ssid_length;
        self->wclHasHiddenSsid = true;
        copySpan(self->wclHiddenBssid, node->ni_bssid, sizeof(self->wclHiddenBssid));
    }
}

void AirportItlwmSkywalkInterface::publishWCLBeacon(const ieee80211_node *node, const uint8_t *ies,
                                                    size_t length)
{
    ieee80211com *ic = fHalService->get80211Controller();

    unsigned channel = 0;
    if (!beaconAcceptable(ic, node, ies, length, channel))
        return;

    size_t size = sizeof(AirportWCL::BeaconMetadata) + length;
    auto metadata = static_cast<AirportWCL::BeaconMetadata *>(IOMalloc(size));
    if (!metadata)
        return;
    *metadata = {};

    const size_t messageSize = beaconFillMetadata(this, node, ies, length, channel, metadata);
    beaconCacheTarget(this, node, metadata, messageSize);
    beaconRememberHidden(this, node, ies, length);

    wclPost(AirportWCL::ScanResult, metadata, messageSize, true);
    IOFree(metadata, size);
}

void AirportItlwmSkywalkInterface::publishEarlyBssid()
{
    const bool targetUnset = AirportWCL::zeroAddress(joinBSSID);
    auto eligible = [&]() -> bool {
        return !wclStopping && earlyBssidPending && joinPending &&
               !assocNotified && targetUnset;
    };
    if (!eligible())
        return;
    if (AirportWCL::zeroAddress(earlyBssid))
    {
        earlyBssidPending = false;
        return;
    }
    copySpan(joinBSSID, earlyBssid, sizeof(joinBSSID));
    setCurrentApAddress(reinterpret_cast<ether_addr *>(joinBSSID));
    earlyBssidPending = false;
}

void AirportItlwmSkywalkInterface::clearWCLPMKSA()
{
    auto ic = fHalService->get80211Controller();
    ieee80211_pmk *pmk;
    while ((pmk = TAILQ_FIRST(&ic->ic_pmksa)))
    {
        TAILQ_REMOVE(&ic->ic_pmksa, pmk, pmk_next);
        explicit_bzero(pmk, sizeof(*pmk));
        ::free(pmk);
    }
}

IOReturn AirportItlwmSkywalkInterface::setCLEAR_PMKSA_CACHE(void *)
{
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(11));
    return kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::installWCLKey(apple80211_key *key)
{
    static_assert(sizeof(apple80211_key) == 0x94, "WCL cipher key layout");
    if (!key || !AirportWCL::validCipherKey(key->key_cipher_type, key->key_len, key->key_flags,
                                            key->key_index, key->key_rsc_len))
        return kIOReturnBadArgument;
    auto ic = fHalService->get80211Controller();
    auto ni = ic->ic_bss;
    if (!ic->ic_wcl_enterprise || !ni || ic->ic_state != IEEE80211_S_RUN)
        return kIOReturnNotReady;
    if (key->key_cipher_type == APPLE80211_CIPHER_PMK ||
        key->key_cipher_type == APPLE80211_CIPHER_PMKSA ||
        key->key_cipher_type == APPLE80211_CIPHER_MSK)
    {
        // WCL's native user-client rejects PTK/GTK, and delivers a PMK/MSK
        // instead. Use the existing net80211 four-way/group-key handshake.
        if (!ieee80211_is_8021x_akm((enum ieee80211_akm)ni->ni_rsnakms))
            return kIOReturnBadArgument;
        uint8_t any = 0;
        for (auto byte : key->key_ea.octet)
            any |= byte;
        if (any && !IEEE80211_ADDR_EQ(key->key_ea.octet, ni->ni_bssid))
            return kIOReturnBadArgument;
        auto pmk = ieee80211_pmksa_add(ic, (enum ieee80211_akm)ni->ni_rsnakms, ni->ni_macaddr,
                                       key->key, 0);
        IOReturn result = pmk ? kIOReturnSuccess : kIOReturnNoMemory;
        return result;
    }
    return kIOReturnUnsupported;
}

IOReturn AirportItlwmSkywalkInterface::accessWCLRSN(apple80211_rsn_ie_data *data, bool write)
{
    if (!data)
        return kIOReturnBadArgument;
    auto ic = fHalService->get80211Controller();
    if (write)
    {
        if (!AirportWCL::validRSNOverride(data->ie, data->len))
            return kIOReturnBadArgument;
        // net80211 constructs negotiated IEs for its own key handshake.
        return kIOReturnUnsupported;
    }
    const uint8_t *ie = ic->ic_bss ? ic->ic_bss->ni_rsnie : nullptr;
    if (!ie)
        return kIOReturnNotReady;
    size_t length = size_t(ie[1]) + 2;
    if (length > sizeof(data->ie))
        return kIOReturnBadArgument;
    bzero(data, sizeof(*data));
    data->version = APPLE80211_VERSION;
    data->len = length;
    memcpy(data->ie, ie, length);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::beginWCLJoin(apple80211AssocCandidates *request)
{
    AirportWCL::JoinRequest join;
    if (!AirportWCL::decodeJoin(request, 0x2cc, join))
    {
        return kIOReturnBadArgument;
    }
    return startWCLJoin(join);
}

static void resetJoinChannelHint(ieee80211com *ic, bool includeScanState)
{
    ic->ic_join_chan = 0;
    ic->ic_join_chan_retries = 0;
    if (includeScanState)
        ic->ic_join_chan_scanned = 0;
}

IOReturn AirportItlwmSkywalkInterface::startWCLJoin(AirportWCL::JoinRequest &join)
{
    const auto auth = AirportWCL::classifyLegacyAuth(join);
    const bool personal = auth == AirportWCL::LegacyAuth::Personal;
    const bool sae = auth == AirportWCL::LegacyAuth::PersonalSAE;
    const bool enterprise = auth == AirportWCL::LegacyAuth::Enterprise;
    const bool supported = auth != AirportWCL::LegacyAuth::Invalid;
    ieee80211com *ic = fHalService->get80211Controller();
    // Never inherit another request's one-channel hint.
    resetJoinChannelHint(ic, false);

    // Applying a private MAC restarts firmware asynchronously. Keep this one
    // request until the HAL reports READY instead of making the user retry.
    // The same applies at boot when IFF_UP is set but the driver has not reached
    // IFF_RUNNING yet: returning Busy/NotReady here makes airportd give up and
    // clear its scan cache before the interface is usable.
    const bool up = (ic->ic_if.if_flags & IFF_UP) != 0;
    const bool running = (ic->ic_if.if_flags & IFF_RUNNING) != 0;
    if (supported && !joinPending && up && (ic->ic_wcl_mac_reconfig || !running))
    {
        deferredJoin = join;
        copySpan(joinBSSID, join.bssid, sizeof(joinBSSID));
        explicit_bzero(&join, sizeof(join));
        joinDeferred = joinPending = true;
        joinTimer->setTimeoutMS(30000);
        itlWCLTrace('j', 0, kIOReturnSuccess, 1);
        return kIOReturnSuccess;
    }

    if (!supported || !(ic->ic_if.if_flags & IFF_RUNNING) || joinPending || scanPending)
    {
        explicit_bzero(&join, sizeof(join));
        return !supported ? kIOReturnUnsupported : kIOReturnBusy;
    }

    if (ic->ic_state == IEEE80211_S_RUN || ic->ic_state == IEEE80211_S_AUTH ||
        ic->ic_state == IEEE80211_S_ASSOC)
        leaveWCLNetwork();
    ieee80211_disable_rsn(ic);
    ieee80211_disable_wep(ic);
    explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
    clearWCLPMKSA();
    ic->ic_flags &= ~(IEEE80211_F_AUTO_JOIN | IEEE80211_F_PSK);
    ic->ic_wcl_enterprise = enterprise;

    // SAE follows the WPA path using the SAE AKM and a password token instead of a PSK.
    const bool wpaFamily = personal || sae || enterprise;
    if (wpaFamily)
    {
        ieee80211_wpaparams wpa = {};
        wpa.i_enabled = 1;
        const uint32_t upper = join.upperAuth;
        if (upper & (APPLE80211_AUTHTYPE_WPA | APPLE80211_AUTHTYPE_WPA_PSK))
            wpa.i_protos |= IEEE80211_WPA_PROTO_WPA1;
        if ((upper &
             (APPLE80211_AUTHTYPE_WPA2 | APPLE80211_AUTHTYPE_WPA2_PSK |
              APPLE80211_AUTHTYPE_SHA256_PSK | APPLE80211_AUTHTYPE_SHA256_8021X)) ||
            sae)
            wpa.i_protos |= IEEE80211_WPA_PROTO_WPA2;
        if (upper & (APPLE80211_AUTHTYPE_WPA_PSK | APPLE80211_AUTHTYPE_WPA2_PSK))
            wpa.i_akms |= IEEE80211_WPA_AKM_PSK;
        if (upper & (APPLE80211_AUTHTYPE_WPA | APPLE80211_AUTHTYPE_WPA2))
            wpa.i_akms |= IEEE80211_WPA_AKM_8021X;
        if (upper & APPLE80211_AUTHTYPE_SHA256_PSK)
        {
            wpa.i_akms |= IEEE80211_WPA_AKM_SHA256_PSK;
            wpa.i_akms |= IEEE80211_WPA_AKM_PSK;
        }
        if (upper & APPLE80211_AUTHTYPE_SHA256_8021X)
            wpa.i_akms |= IEEE80211_WPA_AKM_SHA256_8021X;
        if (sae)
            wpa.i_akms |= IEEE80211_WPA_AKM_SAE;
        /* SAE allows only CCMP, never TKIP. */
        wpa.i_ciphers =
            sae ? IEEE80211_WPA_CIPHER_CCMP : IEEE80211_WPA_CIPHER_CCMP | IEEE80211_WPA_CIPHER_TKIP;
        if (join.rsnLength >= 8 && join.rsn[0] == IEEE80211_ELEMID_RSN && join.rsn[4] == 0 &&
            join.rsn[5] == 0x0f && join.rsn[6] == 0xac)
        {
            if (join.rsn[7] == 2)
                wpa.i_groupcipher = IEEE80211_WPA_CIPHER_TKIP;
            if (join.rsn[7] == 4)
                wpa.i_groupcipher = IEEE80211_WPA_CIPHER_CCMP;
        }
        int error = ieee80211_ioctl_setwpaparms(ic, &wpa);
        if (error && error != ENETRESET)
        {
            explicit_bzero(&join, sizeof(join));
            return kIOReturnBadArgument;
        }

        if (sae)
        {
            /* Derive the token from the raw SAE password; net80211 derives each peer's PWE. */
            if (!ic->ic_wpa3 ||
                ieee80211_sae_password_to_pt(ic->ic_sae_pt, join.key, join.keyLength, join.ssid,
                                             join.ssidLength) != 0)
            {
                ieee80211_disable_rsn(ic);
                explicit_bzero(&join, sizeof(join));
                return kIOReturnUnsupported;
            }
            ic->ic_sae_pt_valid = 1;
        }
        else if (personal)
        {
            if (join.keyCipher == 10)
            {
                /* The caller supplied a passphrase rather than a 32-byte PSK. */
                join.key[join.keyLength] = 0;
                if (pbkdf2_sha1(reinterpret_cast<const char *>(join.key), join.ssid,
                                join.ssidLength, 4096, ic->ic_psk, sizeof(ic->ic_psk)) != 0)
                {
                    explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
                    explicit_bzero(&join, sizeof(join));
                    return kIOReturnBadArgument;
                }
            }
            else
            {
                copySpan(ic->ic_psk, join.key, sizeof(ic->ic_psk));
            }
            ic->ic_flags |= IEEE80211_F_PSK;
        }
        else if (join.keyLength == IEEE80211_PMK_LEN)
        {
            bool cached = true;
            if (upper & (APPLE80211_AUTHTYPE_WPA | APPLE80211_AUTHTYPE_WPA2))
                cached = ieee80211_pmksa_add(ic, IEEE80211_AKM_8021X, join.bssid, join.key, 0) !=
                         nullptr;
            if (cached && (upper & APPLE80211_AUTHTYPE_SHA256_8021X))
                cached = ieee80211_pmksa_add(ic, IEEE80211_AKM_SHA256_8021X, join.bssid, join.key,
                                             0) != nullptr;
            if (!cached)
            {
                clearWCLPMKSA();
                explicit_bzero(&join, sizeof(join));
                return kIOReturnNoMemory;
            }
        }
    }
    else if (auth == AirportWCL::LegacyAuth::Wep)
    {
        ieee80211_nwkey keys = {};
        keys.i_wepon = IEEE80211_NWKEY_WEP;
        keys.i_defkid = join.keyIndex + 1;
        keys.i_key[join.keyIndex].i_keylen = join.keyLength;
        keys.i_key[join.keyIndex].i_keydat = join.key;
        int error = ieee80211_ioctl_setnwkeys(ic, &keys);
        if (error && error != ENETRESET)
        {
            explicit_bzero(&join, sizeof(join));
            return kIOReturnBadArgument;
        }
    }

    ic->ic_des_esslen = join.ssidLength;
    copySpan(ic->ic_des_essid, join.ssid, sizeof(ic->ic_des_essid));
    copySpan(ic->ic_des_bssid, join.bssid, 6);
    copySpan(joinBSSID, join.bssid, 6);
    ic->ic_flags |= IEEE80211_F_DESBSSID;

    /*
     * The join record carries its BSS channel in the low byte of the chanspec.
     * The node table is often empty at this point, so try this channel first.
     */
    {
        const unsigned requested = join.channelSpec & 0xff;
        const bool valid = requested > 0 && requested <= IEEE80211_CHAN_MAX &&
                           ic->ic_channels[requested].ic_flags != 0;
        ic->ic_join_chan = valid ? requested : 0;
        ic->ic_join_chan_retries = 0;
    }

    ic->ic_wcl_join_requested = true;
    ic->ic_wcl_scan_requested = false;
    current_authtype_lower = join.lowerAuth;
    current_authtype_upper = join.upperAuth;
    explicit_bzero(&join, sizeof(join));
    wclBssValid = false;
    joinPending = true;
    assocNotified = firstBeaconNotified = portAuthorized = false;
    wclFirstBeaconHeld = false;
    wclAssociatedBeacons = 0;
    bzero(wclBeaconInfo, sizeof(wclBeaconInfo));
    disassocIsVoluntary = false;
    joinTimer->setTimeoutMS(30000);

    if (ic->ic_state != IEEE80211_S_SCAN && ic->ic_newstate(ic, IEEE80211_S_SCAN, -1))
    {
        joinPending = false;
        joinTimer->cancelTimeout();
        ic->ic_wcl_join_requested = false;
        clearWCLPMKSA();
        ic->ic_wcl_enterprise = false;
        explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
        return kIOReturnError;
    }
    return kIOReturnSuccess;
}

void AirportItlwmSkywalkInterface::resumeWCLJoin()
{
    if (!joinDeferred || wclStopping)
        return;
    AirportWCL::JoinRequest join = deferredJoin;
    explicit_bzero(&deferredJoin, sizeof(deferredJoin));
    joinDeferred = joinPending = false;
    joinTimer->cancelTimeout();
    const IOReturn status = startWCLJoin(join);
    explicit_bzero(&join, sizeof(join));
    itlWCLTrace('j', 1, uint32_t(status), 0);
    if (status == kIOReturnSuccess)
        return;
    joinPending = true;
    finishWCLJoin(1, 0, status);
}

void AirportItlwmSkywalkInterface::finishWCLJoin(uint16_t status, uint16_t reason,
                                                 IOReturn driverStatus)
{
    if (!joinPending)
        return;
    AirportWCL::ConnectionEvent event = {};
    event.status = status;
    event.reason = reason;
    copySpan(event.peers[0].bssid, joinBSSID, 6);
    event.peers[0].driverStatus = driverStatus;
    joinPending = false;
    joinDeferred = false;
    explicit_bzero(&deferredJoin, sizeof(deferredJoin));
    joinTimer->cancelTimeout();
    wclPost(AirportWCL::ConnectComplete, &event, sizeof(event), true);
    // A join ends here either way, and its one-channel hint ends with it: left set, the hint was
    // read as "this is the channel to scan" by the next framework sweep, which then covered one
    // channel and reported success with no SSIDs.
    ieee80211com *ic = fHalService ? fHalService->get80211Controller() : nullptr;
    if (ic != nullptr) {
        ic->ic_join_chan = 0;
        ic->ic_join_chan_retries = 0;
    }
    if (!status) {
        if (ic != nullptr)
            ic->ic_wcl_join_requested = false;
        return;
    }
    portAuthorized = false;
    updateWCLLinkQuality(true);
    ic->ic_wcl_join_requested = false;
    clearWCLPMKSA();
    ic->ic_wcl_enterprise = false;
    explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
}

void AirportItlwmSkywalkInterface::wclJoinTimeout(OSObject *owner, IOTimerEventSource *)
{
    auto self = OSDynamicCast(AirportItlwmSkywalkInterface, owner);
    if (self && !self->wclStopping)
    {
        self->finishWCLJoin(1, 1004, kIOReturnTimeout);
        self->leaveWCLNetwork();
    }
}

void AirportItlwmSkywalkInterface::wclScanDeferTimeout(OSObject *owner, IOTimerEventSource *)
{
    auto self = OSDynamicCast(AirportItlwmSkywalkInterface, owner);
    if (self && !self->wclStopping)
        self->resumeWCLScan();
}

void AirportItlwmSkywalkInterface::resumeWCLScan()
{
    if (!scanDeferred || wclStopping)
        return;
    ieee80211com *ic = fHalService->get80211Controller();
    if (!(ic->ic_if.if_flags & IFF_RUNNING))
    {
        // airportd's own scan timeout is ~20 s; do not hold it forever.
        if (++scanDeferTries > 100)
        {
            scanDeferred = false;
            scanDeferTries = 0;
            explicit_bzero(&deferredScan, sizeof(deferredScan));
            finishWCLScan(kIOReturnNotReady);
            return;
        }
        if (scanDeferTimer)
            scanDeferTimer->setTimeoutMS(200);
        return;
    }
    AirportWCL::ScanRequest scan = deferredScan;
    explicit_bzero(&deferredScan, sizeof(deferredScan));
    scanDeferred = false;
    scanDeferTries = 0;
    scanPending = false;
    const IOReturn status = startWCLScan(scan);
    explicit_bzero(&scan, sizeof(scan));
    if (status != kIOReturnSuccess)
    {
        scanPending = true;
        finishWCLScan(status);
    }
}

IOReturn AirportItlwmSkywalkInterface::leaveWCLNetwork()
{
    ieee80211com *ic = fHalService->get80211Controller();
    portAuthorized = false;
    updateWCLLinkQuality(true);
    joinPending = false;
    joinDeferred = false;
    explicit_bzero(&deferredJoin, sizeof(deferredJoin));
    joinTimer->cancelTimeout();
    ic->ic_wcl_join_requested = false;
    wclAssociatedBeacons = 0;
    wclBssValid = false;
    disassocIsVoluntary = true;
    ic->ic_deauth_reason = IEEE80211_REASON_AUTH_LEAVE;
    // Tell the AP we are leaving, as setDISASSOCIATE (non-WCL path) does. net80211's RUN -> SCAN is
    // its beacon-miss transition and sends nothing, so the AP kept this Mac associated; the next
    // join's authentication got a disassociation and failed after 10 s.
    if (ic->ic_state > IEEE80211_S_AUTH && ic->ic_bss != NULL)
        IEEE80211_SEND_MGMT(ic, ic->ic_bss, IEEE80211_FC0_SUBTYPE_DEAUTH,
                            IEEE80211_REASON_AUTH_LEAVE);
    if (ic->ic_state > IEEE80211_S_SCAN)
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
    ieee80211_disable_rsn(ic);
    ieee80211_disable_wep(ic);
    explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
    clearWCLPMKSA();
    ic->ic_wcl_enterprise = false;
    ic->ic_flags &= ~(IEEE80211_F_PSK | IEEE80211_F_DESBSSID);
    ic->ic_des_esslen = 0;
    bzero(ic->ic_des_essid, sizeof(ic->ic_des_essid));
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::abortWCLJoin()
{
    leaveWCLNetwork();
    wclPost(AirportWCL::JoinAbortComplete, nullptr, 0, true);
    return kIOReturnSuccess;
}

// IOSkywalkNetworkInterface::reportLinkQuality(q) sets the BSD link-quality metric
// (ifnet_set_link_quality). configd exposes it as State:/Network/Interface/en0/LinkQuality, and
// apsd connects push only over an interface whose metric is not "off" (-2). Nothing set it on
// Tahoe: the pre-Skywalk setLinkQualityMetric(100) at link-up is disabled in the V2 path, and
// IO80211SkywalkInterface::setLQM is an empty stub, so en0 remained "off" and push, iMessage and
// other Apple services never used Wi-Fi. Non-virtual, exported by IOSkywalkFamily.
extern "C" IOReturn
itlReportLinkQuality(IOSkywalkNetworkInterface *,
                     unsigned int) __asm__("__ZN25IOSkywalkNetworkInterface17reportLinkQualityEj");

namespace
{
// Kernel IFNET_LQM_THRESH_* values; "off" is AirportWCL::kLinkQualityOff (WCL.hpp).
constexpr int32_t kLinkQualityBad = 10, kLinkQualityPoor = 50, kLinkQualityGood = 100;
int32_t linkQualityForRSSI(int32_t rssi)
{
    if (rssi >= -70)
        return kLinkQualityGood;
    if (rssi >= -80)
        return kLinkQualityPoor;
    return kLinkQualityBad;
}
} // namespace

// WCL learns the link RSSI only from LqmUpdate. The beacon-driven update above rarely runs while
// associated because firmware filters most beacons, leaving WCL at 0 dBm; airportd then rates
// en0's link quality "off" (-2), apsd avoids Wi-Fi, and push/iMessage stop.
// Posts an RSSI-only update every 2 s while the port is up; handleLqmUpdate stores the RSSI
// first and, with the snapshot and counter flags clear, returns there.
// On Sequoia only en0's link-quality metric is reported: IO80211Family 24H241 has the same empty
// setLQM stub and no other reportLinkQuality caller, so the same "off" rating is expected. The
// RSSI-only LqmUpdate below uses Tahoe's WCL layout and remains Tahoe-only.
// itlwm_lqmint=N (seconds, 1..60): post LqmUpdate only on a 3 dB RSSI change or after N
// seconds since the previous one. Each LqmUpdate makes WCL announce RSSI_CHANGED; with the 2 s
// timer plus every eighth beacon that was ~1.7 events/s, each triggering client queries to
// airportd. Apple's drivers report on change. When unset, every update is posted, as before.
uint32_t itlLqmMinIntervalSec;

bool AirportItlwmSkywalkInterface::wclLqmPostAllowed(int32_t rssi)
{
    if (itlLqmMinIntervalSec == 0)
        return true;
    uint64_t now;
    absolutetime_to_nanoseconds(mach_absolute_time(), &now);
    const int32_t delta = rssi >= wclLqmLastPostRssi
                              ? rssi - wclLqmLastPostRssi
                              : wclLqmLastPostRssi - rssi;
    const bool recent = wclLqmLastPostNs != 0 && delta < 3 &&
                        now - wclLqmLastPostNs <
                            uint64_t(itlLqmMinIntervalSec) * 1000000000ULL;
    if (recent)
    {
        ++wclLqmSuppressed;
        if ((wclLqmSuppressed % 64) == 0 && instance != nullptr)
            ITL_DIAG(instance->setProperty("ItlwmWCLLqmSuppressed", wclLqmSuppressed, 32));
        return false;
    }
    wclLqmLastPostNs = now;
    wclLqmLastPostRssi = rssi;
    return true;
}

void AirportItlwmSkywalkInterface::wclPostLinkQuality()
{
    auto mayRun = [&]() -> bool {
        return !wclStopping && portAuthorized && instance != nullptr;
    };
    if (!mayRun())
        return;
    ++wclLqmTicks;
    if ((wclLqmTicks & 1) != 0)
        return;

    apple80211_rssi_data rssi = {};
    auto rssiUsable = [&]() -> bool {
        return getRSSI(&rssi) == kIOReturnSuccess && rssi.aggregate_rssi < 0;
    };
    if (!rssiUsable())
        return;

    const int32_t quality = linkQualityForRSSI(rssi.aggregate_rssi);
    auto reportMetric = [&](const char *key, uint64_t value) {
        ITL_DIAG(instance->setProperty(key, value, 32));
    };
    if (quality != wclLinkQualityReported)
    {
        const IOReturn result = itlReportLinkQuality(
            static_cast<IOSkywalkNetworkInterface *>(this), uint32_t(quality));
        if (result == kIOReturnSuccess)
            wclLinkQualityReported = quality;
        reportMetric("ItlwmWCLLinkQuality", uint64_t(uint32_t(quality)));
        reportMetric("ItlwmWCLLinkQualityResult", uint64_t(uint32_t(result)));
    }

#if __IO80211_TARGET != __MAC_15_2
    AirportWCL::LqmBeaconUpdate update = {};
    update.rssiValid = 1;
    update.rssi = rssi.aggregate_rssi;
    if (!wclLqmPostAllowed(rssi.aggregate_rssi))
        return;
    wclPost(AirportWCL::LqmUpdate, &update, sizeof(update), true);
    ++wclLqmPeriodicPosts;
    if (wclLqmPeriodicPosts == 1 || (wclLqmPeriodicPosts % 30) == 0)
    {
        reportMetric("ItlwmWCLLqmPeriodicPosts", wclLqmPeriodicPosts);
        reportMetric("ItlwmWCLLqmBeaconPosts", wclLqmBeaconPosts);
        reportMetric("ItlwmWCLLqmLastRssi", uint64_t(uint32_t(rssi.aggregate_rssi)));
    }
#endif
}

void AirportItlwmSkywalkInterface::handleWCLLink(bool up)
{
    if (wclStopping)
        return;
    portAuthorized = up;

    // The link status withheld until the four-way handshake completed is now
    // reported; the held first beacon is replayed in the same pass.
    auto replayHeldBeacon = [&]() {
        wclFirstBeaconHeld = false;
        firstBeaconNotified = true;
        AirportWCL::LinkStatusEvent link = {};
        copySpan(link.bssid, joinBSSID, sizeof(link.bssid));
        link.up = 1;
        link.reason = 255;
        wclLinkIndicated = true;
        wclPost(AirportWCL::LinkStatus, &link, sizeof(link), true);
        AirportWCL::FirstBeaconEvent event = {};
        copySpan(event.peer.bssid, joinBSSID, 6);
        wclPost(AirportWCL::FirstBeacon, &event, sizeof(event), true);
    };
    if (up && wclFirstBeaconHeld)
        replayHeldBeacon();

    // A new link (or none) resets the LQM gate, so the first post-join update
    // is never suppressed.
    wclLqmLastPostNs = 0;

    if (!up)
    {
        AirportWCL::resetLinkQuality(wclLinkQualityReported, [this](int32_t quality) {
            itlReportLinkQuality(static_cast<IOSkywalkNetworkInterface *>(this),
                                  uint32_t(quality));
        });
    }

    auto announceDown = [&]() {
        AirportWCL::LinkStatusEvent event = {};
        copySpan(event.bssid, joinBSSID, sizeof(event.bssid));
        event.reason = 255;
        wclLinkIndicated = false;
        wclBssValid = false;
        wclPost(AirportWCL::LinkStatus, &event, sizeof(event), true);
    };
    if (!up && wclLinkIndicated)
        announceDown();

    if (up && joinPending && firstBeaconNotified)
        finishWCLJoin(0, 0, kIOReturnSuccess);
    updateWCLLinkQuality(true);
}

void AirportItlwmSkywalkInterface::evtCountryUpdate(AirportItlwmSkywalkInterface *self)
{
    self->deferWCLCountryUpdate();
}

void AirportItlwmSkywalkInterface::evtResetBegin(AirportItlwmSkywalkInterface *self)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    self->portAuthorized = false;
    self->updateWCLLinkQuality(true);
    if (ic->ic_wcl_mac_reconfig)
        return;
    uint32_t reset = 0;
    self->wclPost(AirportWCL::ResetInterface, &reset, sizeof(reset), true);
}

void AirportItlwmSkywalkInterface::evtReadyOrStopped(AirportItlwmSkywalkInterface *self, int code)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    const bool ready = code == IEEE80211_EVT_DRIVER_READY;
    if (!ready)
    {
        self->finishWCLScan(ic->ic_wcl_mac_reconfig ? kIOReturnAborted : kIOReturnOffline);
        self->finishWCLJoin(1, 0, kIOReturnOffline);
        self->portAuthorized = false;
        AirportWCL::resetLinkQuality(self->wclLinkQualityReported,
                                     [self](int32_t quality) {
                                         itlReportLinkQuality(
                                             static_cast<IOSkywalkNetworkInterface *>(self),
                                             uint32_t(quality));
                                     });
        self->updateWCLLinkQuality(true);
        ic->ic_wcl_join_requested = false;
        self->clearWCLPMKSA();
        ic->ic_wcl_enterprise = false;
        explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
    }
    // An address application is requested by WCL itself, not a new adapter
    // reset. Replaying firmware-load events rotates the scan MAC again and
    // recursively restarts the card.
    if (AirportWCL::consumeMacReconfiguration(ic->ic_wcl_mac_reconfig, ready))
    {
        if (ready)
            self->resumeWCLJoin();
        return;
    }
    if (ready)
    {
        uint32_t reset = 1;
        self->wclPost(AirportWCL::ResetInterface, &reset, sizeof(reset), true);
    }
    AirportWCL::DriverAvailability event = {};
    event.version = 3;
    event.available = ready;
    event.reason = ready ? 0xe0821803 : 0xe0821804;
    self->wclPost(AirportWCL::DriverAvailable, &event, sizeof(event), true);
    if (ready)
        self->resumeWCLJoin();
}

void AirportItlwmSkywalkInterface::evtBeacon(AirportItlwmSkywalkInterface *self, void *data)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    auto beacon = static_cast<ieee80211_beacon_event *>(data);
    if (!beacon)
        return;

    const bool sameBssid = IEEE80211_ADDR_EQ(beacon->node->ni_bssid, self->joinBSSID);
    const bool frameLooksValid = beacon->frame &&
                                  beacon->frame_length >= 36 &&
                                  beacon->frame_length <= 0x800 &&
                                  (beacon->frame[0] & 0xfc) ==
                                      IEEE80211_FC0_SUBTYPE_BEACON;

    // Retain the actual associated beacon (advancing TSF included); WCL polls
    // BEACON_INFO to tell a fresh reception from a stale BSS.
    if (self->assocNotified && (self->joinPending || self->portAuthorized) && sameBssid &&
        frameLooksValid)
    {
        uint32_t length = uint32_t(beacon->frame_length);
        bzero(self->wclBeaconInfo, sizeof(self->wclBeaconInfo));
        memcpy(self->wclBeaconInfo, &length, sizeof(length));
        memcpy(self->wclBeaconInfo + 4, beacon->frame, length);
        ++self->wclAssociatedBeacons;
        ++self->wclLqmBeacons;

        if (self->portAuthorized && (self->wclLqmBeacons % 8 == 0))
        {
#if __IO80211_TARGET == __MAC_15_2
            apple80211_rssi_data rssi = {};
            if (self->getRSSI(&rssi) == kIOReturnSuccess &&
                self->wclLqmPostAllowed(rssi.aggregate_rssi))
            {
                AirportWCL::SequoiaLqmUpdate update = {};
                update.rssiValid = 1;
                update.rssi = rssi.aggregate_rssi;
                self->wclPost(AirportWCL::LqmUpdate, &update, sizeof(update), true);
            }
#else
            AirportWCL::LqmBeaconUpdate update;
            apple80211_rssi_data gateRssi = {};
            const bool gateHasRssi = self->getRSSI(&gateRssi) == kIOReturnSuccess &&
                                     gateRssi.aggregate_rssi < 0;
            const bool gateOpen =
                !gateHasRssi || self->wclLqmPostAllowed(gateRssi.aggregate_rssi);
            if (gateOpen && AirportWCL::makeBeaconUpdate(
                                self->wclLqmBeacons - self->wclLqmReportedBeacons, update))
            {
                apple80211_rssi_data rssi = {};
                if (self->getRSSI(&rssi) == kIOReturnSuccess && rssi.aggregate_rssi < 0)
                {
                    update.rssiValid = 1;
                    update.rssi = rssi.aggregate_rssi;
#if __IO80211_TARGET == __MAC_26_0
                    if (self->fHalService && self->fHalService->getDriverInfo())
                    {
                        int16_t noise = self->fHalService->getDriverInfo()->getBSSNoise();
                        if (noise > 0)
                            noise = -noise;
                        AirportWCL::setBeaconRadio(update, rssi.aggregate_rssi, noise);
                    }
#endif
                }
                self->wclPost(AirportWCL::LqmUpdate, &update, sizeof(update), true);
                self->wclLqmReportedBeacons = self->wclLqmBeacons;
                ++self->wclLqmBeaconPosts;
            }
#endif
            self->updateWCLLinkQuality();
        }
    }

    const bool duringScan = ic->ic_state == IEEE80211_S_SCAN;
    const bool publishHere = self->scanPending || self->joinPending || duringScan ||
                             (self->portAuthorized && sameBssid);
    if (publishHere)
    {
        if (self->scanPending)
            ++wclScanStats.beaconsWhilePending;
        self->publishWCLBeacon(beacon->node, beacon->ies, beacon->length);
    }

    // Capture the target BSSID from the beacon when the join request named
    // none. A named BSSID stays even if another AP of the same network
    // beacons first.
    if (self->joinPending && !self->assocNotified &&
        AirportWCL::zeroAddress(self->joinBSSID) &&
        AirportWCL::sameSsid(beacon->node->ni_essid, beacon->node->ni_esslen,
                             ic->ic_des_essid, ic->ic_des_esslen))
    {
        if (!AirportWCL::zeroAddress(beacon->node->ni_bssid))
        {
            memcpy(self->earlyBssid, beacon->node->ni_bssid, sizeof(self->earlyBssid));
            self->earlyBssidPending = true;
            if (self->instance && self->instance->getWorkQueue() &&
                self->instance->getWorkQueue()->inGate())
            {
                self->publishEarlyBssid();
            }
            else if (_fCommandGate)
            {
                _fCommandGate->runAction(wclCommand, self,
                                          reinterpret_cast<void *>(18));
            }
        }
    }

    if (self->joinPending && self->assocNotified && !self->firstBeaconNotified && sameBssid)
    {
        AirportWCL::FirstBeaconEvent event = {};
        memcpy(event.peer.bssid, self->joinBSSID, 6);
        if (!self->wclBssValid)
            return;
        // A personal network must not report link-up before the four-way
        // handshake completes; enterprise networks already sent link status
        // at association completion.
        if (!self->portAuthorized && !ic->ic_wcl_enterprise)
        {
            self->wclFirstBeaconHeld = true;
            return;
        }
        self->firstBeaconNotified = true;
        AirportWCL::LinkStatusEvent link = {};
        memcpy(link.bssid, self->joinBSSID, sizeof(self->joinBSSID));
        link.up = 1;
        link.reason = 255;
        self->wclLinkIndicated = true;
        self->wclPost(AirportWCL::LinkStatus, &link, sizeof(link), true);
        self->wclPost(AirportWCL::FirstBeacon, &event, sizeof(event), true);
        if (self->portAuthorized)
            self->finishWCLJoin(0, 0, kIOReturnSuccess);
    }
}

void AirportItlwmSkywalkInterface::evtScanDone(AirportItlwmSkywalkInterface *self)
{
    ++wclScanStats.doneEvents;
    if (!self->scanPending)
        return;
    if (self->scanSkipCompletion)
    {
        self->scanSkipCompletion = false;
        ++wclScanStats.doneSkipped;
    }
    else
    {
        self->scanCompleted = true;
        self->scanSource->setTimeoutMS(0);
    }
}

void AirportItlwmSkywalkInterface::evtAssocDone(AirportItlwmSkywalkInterface *self)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    if (!self->joinPending || self->assocNotified)
        return;
    AirportWCL::AssociationEvent event = {};
    event.status = ic->ic_assoc_status;
    memcpy(event.bssid, self->joinBSSID, 6);
    event.driverStatus = event.status ? kIOReturnError : kIOReturnSuccess;
    if (!event.status)
        resetJoinChannelHint(ic, true);
    self->assocNotified = !event.status;
    self->wclPost(AirportWCL::AssocComplete, &event, sizeof(event), true);
    if (event.status)
        self->finishWCLJoin(event.status, 0, kIOReturnError);
}

void AirportItlwmSkywalkInterface::evtDeauth(AirportItlwmSkywalkInterface *self)
{
    ieee80211com *ic = self->fHalService->get80211Controller();
    self->portAuthorized = false;
    self->updateWCLLinkQuality(true);
    AirportWCL::DeauthEvent event = {};
    event.reason = ic->ic_deauth_reason;
    if (ic->ic_bss)
        memcpy(event.bssid, ic->ic_bss->ni_bssid, 6);
    self->wclPost(AirportWCL::Deauth, &event, sizeof(event), true);
    self->finishWCLJoin(1, event.reason, kIOReturnOffline);
}

void AirportItlwmSkywalkInterface::handleWCLEvent(int code, void *data)
{
    const bool quietTrace =
        code == IEEE80211_EVT_BEACON || code == IEEE80211_EVT_SCAN_DONE;
    if (!quietTrace)
    {
        const bool insideGate = instance->getWorkQueue()->inGate();
        itlWCLTrace('e', uint32_t(code), insideGate ? 1 : 0, wclStopping ? 1 : 0);
    }
    if (wclStopping)
        return;

    // Lifecycle notifications arriving off the native PostOffice gate are
    // serialized through the command gate; synchronous WCL ioctls never run here.
    const bool lifecycleEvent = code == IEEE80211_EVT_DRIVER_RESET_BEGIN ||
                                 code == IEEE80211_EVT_DRIVER_READY ||
                                 code == IEEE80211_EVT_DRIVER_STOPPED;
    if (lifecycleEvent && !instance->getWorkQueue()->inGate())
    {
        _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(12),
                                 reinterpret_cast<void *>(uintptr_t(code)));
        return;
    }

    switch (code)
    {
    case IEEE80211_EVT_COUNTRY_CODE_UPDATE:
        evtCountryUpdate(this);
        break;
    case IEEE80211_EVT_DRIVER_RESET_BEGIN:
        evtResetBegin(this);
        break;
    case IEEE80211_EVT_DRIVER_READY:
    case IEEE80211_EVT_DRIVER_STOPPED:
        evtReadyOrStopped(this, code);
        break;
    case IEEE80211_EVT_BEACON:
        evtBeacon(this, data);
        break;
    case IEEE80211_EVT_SCAN_DONE:
        evtScanDone(this);
        break;
    case IEEE80211_EVT_STA_ASSOC_DONE:
        evtAssocDone(this);
        break;
    case IEEE80211_EVT_STA_DEAUTH:
        evtDeauth(this);
        break;
    default:
        break;
    }
}

IOReturn AirportItlwmSkywalkInterface::setPM_MODE(apple80211_pm_mode *data)
{
    if (data == nullptr)
        return kIOReturnBadArgument;
    // The framework sends 0x188 (392) bytes for APPLE80211_IOC_PM_MODE, but
    // the structure layout was never published: only the first two words
    // are known to carry the request; the rest holds whatever the framework
    // had in its buffer. The values are therefore recorded only,
    // never acted upon.
    //
    // The driver has no power mode of its own, so accepting the request simply
    // prevents a failure report on every join.
    pmMode = data->mode;
    pmModeFlags = data->flags;
    itlWCLTrace('P', pmMode, pmModeFlags, 0);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getWCL_FW_HOT_CHANNELS(apple80211_fw_hot_channels *data)
{
    if (data == nullptr)
        return kIOReturnBadArgument;
    // The framework builds its neighbour cache from the firmware hot-channel
    // list. Intel firmware exposes no such host list.
    // An empty list leaves driver behavior unchanged and only stops the
    // framework from reporting failure on every join. IO80211's
    // WCLNeighborCacheManager::constructNeighborCacheFromFWHotChannels requests
    // 0x14 bytes on Sequoia 24H241 and Tahoe 25G342 (verified).
    memset(data, 0, sizeof(*data));
    data->count = 0;
    itlWCLTrace('W', data->count, 0, 0);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setPOWERSAVE(apple80211_powersave_data *data)
{
    if (data == nullptr)
        return kIOReturnBadArgument;
    // The framework tells the driver which radio power-save level to use.
    // The level is stored here: with power saving disabled, the link must no
    // longer report idle, or the framework keeps the radio busy despite the
    // user's request.
    //
    wclPowersaveLevel = data->powersave_level;
    itlWCLTrace('S', wclPowersaveLevel, 0, 0);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getWCL_VALID_CHANNEL_COUNT(unsigned long *count)
{
    if (!count)
        return kIOReturnBadArgument;
    *count = 0;
    if (!_fCommandGate)
        return kIOReturnNotReady;
    // Read under the command gate with the stop check, as its siblings do (audit ST04).
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(16), count);
    return kIOReturnNotReady;
}

IOReturn
AirportItlwmSkywalkInterface::setWCL_LINK_STATE_UPDATE(apple80211_wcl_update_link_state *data)
{
    if (!data)
        return kIOReturnBadArgument;
#if __IO80211_TARGET == __MAC_15_2
    const auto bytes = reinterpret_cast<const uint8_t *>(data);
    if (bytes[6])
    {
        if (bytes[8])
            setCurrentApAddress(reinterpret_cast<ether_addr *>(data));
        if (bytes[7])
            setLinkState(kIO80211NetworkLinkUp, 0, false, 0);
    }
    else
    {
        uint32_t debounce = AirportWCL::read32(bytes + 12);
        setCurrentApAddress(nullptr);
        setLinkState(kIO80211NetworkLinkDown, 0, debounce != 0, debounce);
    }
    IOReturn status = kIOReturnSuccess;
#else
    IOReturn status = IO80211InfraInterface::setWCL_LINK_STATE_UPDATE(data);
#endif
    if (status == kIOReturnSuccess)
        updateWCLLinkQuality(true);
    return status;
}

IOReturn AirportItlwmSkywalkInterface::getWCL_BSS_INFO(apple80211_beacon_msg *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(5), data);
    return kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::getWCL_EXTENDED_BSS_INFO(apple80211_extended_bss_info *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(6), data);
    return kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::copyWCLExtendedBss(void *data)
{
    ieee80211com *ic = fHalService->get80211Controller();
    const bool ready = data != nullptr && ic->ic_bss != nullptr &&
                       (ic->ic_state == IEEE80211_S_RUN ||
                        ic->ic_state == IEEE80211_S_ASSOC);
    if (!ready)
        return kIOReturnNotReady;

    static_assert(sizeof(apple80211_rate_set_data) == 0xbc, "Extended BSS rates size");
    static_assert(sizeof(apple80211_mcs_index_set_data) == 0x10, "Extended BSS MCS size");
    auto bytes = static_cast<uint8_t *>(data);
#if __IO80211_TARGET == __MAC_15_2
    bzero(bytes, 0x1e0);
#else
    bzero(bytes, 0x214);
#endif
    const ieee80211_node *bss = ic->ic_bss;

    auto fillRates = [&]() {
        auto *rates = reinterpret_cast<apple80211_rate_set_data *>(bytes);
        rates->version = APPLE80211_VERSION;
        rates->num_rates = bss->ni_rates.rs_nrates;
        const size_t count = min(size_t(bss->ni_rates.rs_nrates), ARRAY_SIZE(rates->rates));
        for (size_t i = 0; i < count; ++i)
        {
            rates->rates[i].version = APPLE80211_VERSION;
            rates->rates[i].rate = bss->ni_rates.rs_rates[i];
            rates->rates[i].flags = 0;
        }
    };
    auto fillMcs = [&]() {
        auto *mcs = reinterpret_cast<apple80211_mcs_index_set_data *>(bytes + 0xbc);
        mcs->version = APPLE80211_VERSION;
        const size_t mcsCount = min(ARRAY_SIZE(bss->ni_rxmcs), ARRAY_SIZE(mcs->mcs_set_map));
        for (size_t i = 0; i < mcsCount; ++i)
            mcs->mcs_set_map[i] = bss->ni_rxmcs[i];
    };
    fillRates();
    fillMcs();

    apple80211_vht_mcs_index_set_data vht = {};
    vht.version = APPLE80211_VERSION;
    vht.mcs_map = 0xffff;
    if (bss->ni_flags & IEEE80211_NODE_VHT)
        vht.mcs_map = bss->ni_vht_mcsinfo.tx_mcs_map;
    copySpan(bytes + 0xcc, &vht, sizeof(vht));

    uint32_t heVersion = APPLE80211_VERSION;
    uint16_t heMap = 0xffff;
    if (bss->ni_flags & IEEE80211_NODE_HE)
    {
        const bool wide = bss->ni_chw == IEEE80211_CHAN_WIDTH_160;
        const uint16_t rx = le16toh(wide ? ic->ic_he_mcs_nss_supp.rx_mcs_160
                                         : ic->ic_he_mcs_nss_supp.rx_mcs_80);
        const uint16_t tx = le16toh(wide ? bss->ni_he_mcs_nss_supp.tx_mcs_160
                                         : bss->ni_he_mcs_nss_supp.tx_mcs_80);
        heMap = htole16(ieee80211_he_mcs_intersection(rx, tx));
    }
    copySpan(bytes + 0xd4, &heVersion, sizeof(heVersion));
    copySpan(bytes + 0xd8, &heMap, sizeof(heMap));

    if (ic->ic_flags & IEEE80211_F_RSNON)
#if __IO80211_TARGET == __MAC_15_2
        ieee80211_add_rsn(bytes + 0xdd, ic, bss);
#else
        ieee80211_add_rsn(bytes + 0x113, ic, bss);
#endif
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_UPDATE_FAST_LANE(apple80211_fastlane *data)
{
    if (!data)
        return kIOReturnBadArgument;
    // setWCL_UPDATE_FAST_LANE always succeeds: it records whether the AP offers
    // Fastlane (QoS) and, with both bytes set, overrides firmware admission control. WCL's
    // setCurrentBSS requests it with the AP's Fastlane flag right after association and leaves the
    // network if refused ("Fail to set fast lane", then "Update Bss fail"): every WPA2/WPA3 join
    // to such an AP failed (2026-11-13). This driver has no admission control to override.
    const auto bytes = reinterpret_cast<const uint8_t *>(data);
    if (bytes[0] == 0 && bytes[1] == 0)
        return kIOReturnSuccess;
    ++wclFastLaneRequests;
    ITL_DIAG(instance->setProperty("ItlwmWCLFastLaneRequests", wclFastLaneRequests, 32));
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getWCL_LOW_LATENCY_INFO(apple80211_low_latency_info *data)
{
    if (!data)
        return kIOReturnBadArgument;
    // No low-latency or P2P session is implemented by this adapter.
    bzero(data, 4);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getWCL_CHANNELS_INFO(apple80211ChannelInfo *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (!_fCommandGate)
        return kIOReturnNotReady;
    // Read under the command gate with the stop check, as its siblings do (audit ST04).
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(17), data);
    return kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::getCHANNELS_INFO(apple80211_channels_info *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (!_fCommandGate)
        return kIOReturnNotReady;
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(13), data);
    return kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::copyWCLChannels(void *data)
{
    auto info = static_cast<AirportWCL::NativeChannelInfo *>(data);
    bzero(info, sizeof(*info));
    ieee80211com *ic = fHalService->get80211Controller();

    auto channelLive = [&](unsigned ch) -> const ieee80211_channel * {
        const ieee80211_channel *c = &ic->ic_channels[ch];
        if (isset(ic->ic_chan_active, ch) && c->ic_freq)
            return c;
        return nullptr;
    };
    // Single radio, non-SDB: AWDL and the station link share one tuner, so the RTG sequence
    // cannot hold both the AP channel and the AWDL channel.
    // 2026-08 22:13 probe: reporting the infra channel (153) alone made our sequence collapse to
    // a single slot pattern while the peer still advertised "149 149 149 0 0 0 0 0 6 149 149 0".
    // updateSlotsCountConfigs logged "Mismatching channel sequence slots with peer (21/11)", the
    // Ensemble start UMI (0xb000001) was never acked and start failed after the 3 s window.
    // So while associated on 5 GHz report the AWDL channel (149) only and let native keep the RTG
    // window there; 2.4 GHz association keeps the full list.
    const ieee80211_channel *infra =
        (ic->ic_state == IEEE80211_S_RUN && ic->ic_bss) ? ic->ic_bss->ni_chan : nullptr;
    const bool assoc5GHz = infra != nullptr && IEEE80211_IS_CHAN_5GHZ(infra);
    unsigned awdlIdx = 0;
    if (assoc5GHz)
    {
        for (unsigned i = 1; i <= IEEE80211_CHAN_MAX; ++i)
        {
            if (ieee80211_chan2ieee(ic, &ic->ic_channels[i]) == 149 && ic->ic_channels[i].ic_freq != 0)
            {
                awdlIdx = i;
                break;
            }
        }
    }
    const bool awdlOnly = awdlIdx != 0;
    for (unsigned i = 1; i <= IEEE80211_CHAN_MAX; ++i)
    {
        if (awdlOnly && i != awdlIdx)
            continue;
        const ieee80211_channel *channel = channelLive(i);
        if (channel == nullptr)
            continue;
        // radarDFS must mirror the real regulatory flag, not be forced: forcing it on 5GHz made
        // native treat the infra channel as radar-DFS and AWDL never came ON at all (no AWDLUmi /
        // no RTG, and the continuity device was never discovered).
        AirportWCL::appendChannel(
            *info, i, IEEE80211_IS_CHAN_5GHZ(channel), channel->ic_flags & IEEE80211_CHAN_DFS,
            channel->ic_flags & IEEE80211_CHAN_PASSIVE, true,
            IEEE80211_IS_CHAN_HT40(channel) || IEEE80211_IS_CHAN_VHT40(channel),
            IEEE80211_IS_CHAN_VHT80(channel));
    }

    apple80211_country_code_data country = {};
    if (instance->getCOUNTRY_CODE(static_cast<OSObject *>(this), &country) == kIOReturnSuccess)
        copySpan(info->country, country.cc, sizeof(country.cc));

    static uint32_t queries;
    char last[64];
    auto state = [ic](unsigned ch) {
        const ieee80211_channel &c = ic->ic_channels[ch];
        if (!isset(ic->ic_chan_active, ch) || !c.ic_freq)
            return '-';
        if (c.ic_flags & IEEE80211_CHAN_DFS)
            return 'd';
        if (c.ic_flags & IEEE80211_CHAN_PASSIVE)
            return 'p';
        return 'a';
    };
    snprintf(last, sizeof(last), "#%u %.2s 6=%c 36=%c 44=%c 149=%c", ++queries, info->country,
             state(6), state(36), state(44), state(149));
    ITL_DIAG(instance->setProperty("ItlwmChannelsInfoLast", last));

    char mode[64];
    snprintf(mode, sizeof(mode), "%s n=%u ch=%u infra=%u", awdlOnly ? "awdl-only" : "full", info->count,
             awdlOnly ? ieee80211_chan2ieee(ic, &ic->ic_channels[awdlIdx]) : 0u,
             assoc5GHz ? ieee80211_chan2ieee(ic, infra) : 0u);
    ITL_DIAG(instance->setProperty("ItlwmWCLChannelMode", mode));

    // Diagnostic (#23): the six per-channel byte arrays native composes its capability word from.
    // Logged for the channels the RTG path checks, so we can see which slot bit0 actually is.
    char dump[128];
    snprintf(dump, sizeof(dump), "#%u n=%u", queries, info->count);
    for (uint16_t i = 0; i < info->count && i < 400; ++i) {
        const uint8_t ch = info->channel[i];
        if (ch != 149 && ch != 153)
            continue;
        size_t used = strlen(dump);
        if (used + 32 >= sizeof(dump))
            break;
        snprintf(dump + used, sizeof(dump) - used, " ch%u ind=%u dfs=%u ps=%u 40=%u 80=%u", ch,
                 info->indoor[i], info->dfs[i], info->passive[i], info->supports40MHz[i],
                 info->supports80MHz[i]);
    }
    ITL_DIAG(instance->setProperty("ItlwmWCLNativeChan", dump));
    return info->count ? kIOReturnSuccess : kIOReturnNotReady;
}

IOReturn
AirportItlwmSkywalkInterface::getWCL_TRAFFIC_COUNTERS(apple80211_wcl_traffic_counters *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (!_fCommandGate)
        return kIOReturnNotReady;
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(14), data);
    return kIOReturnNotReady;
}

IOReturn AirportItlwmSkywalkInterface::copyWCLTrafficCounters(void *data)
{
    ieee80211com *ic = fHalService->get80211Controller();
    uint64_t timestamp;
    absolutetime_to_nanoseconds(mach_absolute_time(), &timestamp);
    const auto counters =
        AirportWCL::makeTrafficCounters(ic->ic_wcl_tx_packets, ic->ic_wcl_rx_packets, timestamp);
    memcpy(data, &counters, sizeof(counters));
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setWCL_SET_SCAN_HOME_AWAY_TIME(scanHomeAndAwayTime *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (!_fCommandGate)
        return kIOReturnNotReady;
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(15), data);
    return kIOReturnNotReady;
}
#endif

#ifdef AIRPORT_WCL
IOReturn AirportItlwmSkywalkInterface::getBEACON_INFO(apple80211_beacon_info_t *data)
{
    if (!_fCommandGate || !data)
        return kIOReturnNotReady;
    if (canUseCommandGate())
        return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(7), data);
    return kIOReturnNotReady;
}
#endif
