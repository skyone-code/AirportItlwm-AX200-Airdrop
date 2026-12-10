//
//  AirportItlwmV2.cpp
//  AirportItlwm-Sonoma
//
//  Created by qcwap on 2023/6/27.
//  Copyright © 2023 钟先耀. All rights reserved.
//

#include "SkyCountedCopy.hpp"
#include "AirportItlwmV2.hpp"
#include <AWDL/AWDLElection.hpp>
#include <AWDL/AWDLPeerSlot.hpp>
#include <AWDL/AWDLRealtime.hpp>
#if defined(ITL_AWDL_LLW)
#include "AirportLLWInterface.hpp"
#include "AirportItlwmDiag.h"
extern "C" void itlLLWSetRealTimeGroupState(void *, bool)
    __asm__("__ZN22IO80211AWDLPeerManager29setRealTimeGroupRealTimeStateEb");
#endif

// Registry counters published in runs keep their order and 32-bit width.
struct AirportU32Property { const char *name; int64_t value; };
static void publishAirportU32(IORegistryEntry *owner, const AirportU32Property *props, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        ITL_DIAG(owner->setProperty(props[i].name, props[i].value, 32));
}

// Build marker published as AWDLInterfaceBuild; each Xcode target supplies its macOS version.
#ifndef AWDL_BUILD_TAG
#define AWDL_BUILD_TAG "unmarked" // Xcode target always sets it (audit T05)
#endif

// -awdlsamples: keep raw native requests, templates and packets in the registry. They may
// contain addresses and service records, and any local user can read the registry, so they stay off
// by default.
static bool awdlRawSamples;
// Product build (ITLWM_CLEAN): the diagnostic collectors and their registry
// reports are not part of this configuration, whatever the boot arguments say.
#ifdef ITLWM_CLEAN
constexpr bool kItlCleanBuild = true;
#else
constexpr bool kItlCleanBuild = false;
#endif

// Consumed by ItlIwx's follower (-awdlschedsp): macOS's requested AWDL channel sequence,
// the 16 channel numbers from setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE. awdlPlanVersion is odd
// during a copy and increments by 2 per completed plan, letting readers detect a torn plan. 0 means
// no plan yet. Stored only when macOS sends 16 entries with step count 3 (one entry per extended
// AW), the layout the follower expects.
uint8_t awdlPlanChannels[16];
// -awdlrxloss or awdlsched=3, sampled each second by ItlIwx.cpp: tallies every outcome of an
// AWDL data frame passed to awdl0 (previously only delivered and queue-refused were visible).
volatile uint32_t awdlRxParseBad, awdlRxNotOurs, awdlRxSelf, awdlRxAllocFail,
    awdlRxPrepFail, awdlRxCopyFail, awdlRxQueueFail, awdlRxDelivered, awdlRxDisabled;
// Frames whose two per-frame AWDL bytes differ from macOS's defaults (3, 4), plus the latest such
// pair. They were once dropped as unparseable.
volatile uint32_t awdlRxMetaOther, awdlRxMetaLast;
// ItlIwx.cpp reads awdlsched=<bits>: 0x1 selects the scheduler set (default with the tested
// set), 0x2 diagnostics.
extern bool itlResFlag(const char *name, uint32_t bit);
volatile uint32_t awdlPlanVersion;
// Read by ItlIwx's follower: macOS's election outcome from setAWDL_ELECTION_PARAMS and
// setAWDL_AWDL_ADVERTISERS (AWDL::MacOSElectionChoice). awdlMacChoiceVersion is odd during
// the copy, like the plan version.
AWDL::MacOSElectionChoice awdlMacChoice;
volatile uint32_t awdlMacChoiceVersion;
volatile uint32_t awdlMacChoiceParams, awdlMacChoiceAdvertisers, awdlMacChoiceRejected;
static AWDL::MacOSElectionChoice
    awdlMacChoiceWork; // the writer's copy (IO80211's ioctls are serialised)
static uint64_t macChoiceNowMicroseconds()
{
    uint64_t uptime, ns;
    clock_get_uptime(&uptime);
    absolutetime_to_nanoseconds(uptime, &ns);
    return ns / 1000;
}
static void macChoicePublish()
{
    ++awdlMacChoiceVersion;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    memcpy(&awdlMacChoice, &awdlMacChoiceWork, sizeof(awdlMacChoice));
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    ++awdlMacChoiceVersion;
}
// ItlIwx.cpp -awdlschedmacchan: macOS's AWDL secondary master channel (0 means unset).
volatile uint32_t awdlReqSecondaryMaster;
// -awdlumi, ItlIwx.cpp: 1 while a unicast MI from macOS is queued; the peer manager requests one
// (sendUnicastMI, from handleUmiTimer) when a peer waits on this Mac, for example to establish a
// data path.
volatile uint32_t awdlUmiPending, awdlUmiGo;
static uint32_t awdlUmiReoffers;
volatile uint64_t awdlUmiAtUS;
static bool umiEnabled()
{
    static int cached = -1;
    if (cached < 0)
    {
        int dummy = 0;
        cached = PE_parse_boot_argn("-awdlumi", &dummy, sizeof(dummy)) ? 1 : 0;
    }
    return cached == 1;
}
static uint64_t uptimeMicroseconds()
{
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000;
}
// Read in ItlIwx.cpp: when macOS last changed its master-indication content (services, host name,
// every TLV except per-frame and schedule types), and how often. Timing the sync-frame template
// showed it carries no services; measurement only.
volatile uint64_t awdlTemplateChangeUS;
volatile uint32_t awdlTemplateChanges;
static uint32_t awdlMiContentHash;
// What macOS's OOB_AUTO_REQUEST asks the firmware for
// (IO80211AWDLPeerManager::updatePrimaryPayloadMI, 26.7.2): +0x0c a random send offset in
// microseconds, +0x10 the MI bitmap (default 0xffffffff; 0x05050505 means slots 0, 2, 8, 10, one
// bit per slot across two 16-slot sequences), +0x14 options. awdlForceMI (set by ItlIwx.cpp
// around a build) makes the next frame an MI; awdlLastBuildMI records whether the last built
// frame was a broadcast MI.
volatile uint32_t awdlMiBitmap = 0xffffffffU, awdlMiOffsetUS, awdlMiOptions,
                  awdlMiBitmapChanges;
volatile int awdlForceMI, awdlLastBuildMI;
static uint32_t masterIndicationContentHashOf(const uint8_t *tlvs, size_t length)
{
    // Types 4, 5, 12, 18, 20, 21 and 24 (sync, election, data path, channel sequence, sync tree,
    // version) change per frame or with the schedule (as the service-timing tracker); all other
    // types are content.
    const uint32_t volatileTypes =
        (1u << 4) | (1u << 5) | (1u << 12) | (1u << 18) | (1u << 20) | (1u << 21) | (1u << 24);
    uint32_t h = 2166136261U;
    for (size_t i = 0; i + 3 <= length;)
    {
        const size_t n = size_t(tlvs[i + 1]) | size_t(tlvs[i + 2]) << 8;
        if (i + 3 + n > length)
            break;
        if (!(volatileTypes & (1u << (tlvs[i] & 31))))
            for (size_t k = 0; k < 3 + n; ++k)
                h = (h ^ tlvs[i + k]) * 16777619U;
        i += 3 + n;
    }
    return h;
}
// ItlIwx.cpp: the 16 channels the radio actually follows while the macOS-plan follower runs with
// -awdlschedadvertise; otherwise false, and our frames advertise the fixed channel as before.
extern volatile uint32_t awdlPeerSlotAnnounced;   // ItlIwx.cpp: entries the peer announces
extern bool executePlan(uint8_t *out);
extern uint32_t awdlSchedRtgSlots;
extern uint8_t awdlRtgSlotIndex;
bool itlAwdlRtgActive(uint64_t nowUS);
// ItlIwx.cpp: our election metric and counter, as macOS stored them in the template's election v2
// TLV, for the driver's election; also the election result and clock our frames should advertise.
volatile uint32_t awdlSelfMetric, awdlSelfCounter, awdlSelfKnown;
// Our election ID (from macOS's template) and the election RSSI threshold macOS sends to the chip.
volatile uint32_t awdlSelfElectionId, awdlSelfElectionIdKnown;
volatile int32_t awdlElectionRssiFromMacOS; // 0 = not sent yet
// -awdlsvctiming, read through -awdllog from the AWDL_Log ring: IOLog output from this
// kext does not reach macOS's log. Testing aid for service-discovery timing ("SKYSVC ..." with
// uptime in ms). Records which TLV types of macOS's master-indication template changed (not the
// values), when the first MI frame carrying that change was built, and (ItlIwx.cpp) when a peer's
// service response unseen for 10 s arrives. Nothing else changes.
volatile uint32_t itlSvcUpdates; // template updates that changed a non-timing TLV
volatile uint64_t itlSvcLastUpdateUS;
static int itlSvcTimingState; // 0 not read, 1 off, 2 on
static bool itlSvcTxPending;
static uint32_t itlSvcTypeHash[32];
static uint64_t itlSvcNowUS()
{
    uint64_t uptime, ns;
    clock_get_uptime(&uptime);
    absolutetime_to_nanoseconds(uptime, &ns);
    return ns / 1000;
}
bool itlSvcTimingOn()
{
    if (kItlCleanBuild)
        return false;
    if (!itlSvcTimingState)
    {
        int dummy = 0;
        itlSvcTimingState = PE_parse_boot_argn("-awdlsvctiming", &dummy, sizeof(dummy)) ? 2 : 1;
    }
    return itlSvcTimingState == 2;
}
// A fresh template: per TLV type, a hash of its values; types 4, 5, 12, 18, 20, 21 and 24 (sync,
// election, data path, channel sequence, sync tree, version) change per frame or with the schedule
// and are not counted.
static inline size_t itlSvcTlvLen(const uint8_t *p)
{
    return size_t(p[1]) | size_t(p[2]) << 8;
}
static inline uint32_t itlSvcFoldByte(uint32_t h, uint8_t b)
{
    return (h ^ b) * 16777619u;
}
static inline uint32_t itlSvcChangedMask(const uint32_t *now, const uint32_t *old)
{
    uint32_t mask = 0;
    for (unsigned t = 0; t < 32; ++t)
        if (now[t] != old[t])
            mask |= 1u << t;
    return mask;
}
static void itlSvcNoteTemplate(const uint8_t *tlvs, size_t length)
{
    if (tlvs == nullptr)
        return;
    if (!itlSvcTimingOn())
        return;

    uint32_t hash[32] = {};
    uint32_t present = 0;
    const uint8_t *cursor = tlvs;
    const uint8_t *const tail = tlvs + length;

    while (cursor + 3 <= tail)
    {
        const size_t n = itlSvcTlvLen(cursor);
        if (cursor + 3 + n > tail)
            break;
        const unsigned type = cursor[0] & 31;
        uint32_t seed = hash[type] != 0 ? hash[type] : 2166136261u;
        const uint8_t *body = cursor + 3;
        for (size_t k = 0; k < n; ++k)
            seed = itlSvcFoldByte(seed, body[k]);
        hash[type] = seed != 0 ? seed : 1;
        present |= 1u << type;
        cursor += 3 + n;
    }

    const uint32_t volatileTypes =
        (1u << 4) | (1u << 5) | (1u << 12) | (1u << 18) | (1u << 20) | (1u << 21) | (1u << 24);
    uint32_t changed = itlSvcChangedMask(hash, itlSvcTypeHash);
    memcpy(itlSvcTypeHash, hash, sizeof(hash));
    changed &= ~volatileTypes;
    if (changed == 0)
        return;

    const uint64_t now = itlSvcNowUS();
    itlSvcUpdates += 1;
    const uint32_t number = itlSvcUpdates;
    itlSvcLastUpdateUS = now;
    itlSvcTxPending = true;
    XYLog("SKYSVC %llu upd #%u changed types 0x%08x present 0x%08x len %u\n",
          (unsigned long long)(now / 1000), number, changed, present, unsigned(length));
}
// The frame builder produced an MI frame carrying the template's services.
void itlSvcNoteMiBuilt()
{
    if (!itlSvcTimingOn() || !itlSvcTxPending)
        return;
    itlSvcTxPending = false;
    const uint64_t now = itlSvcNowUS();
    XYLog("SKYSVC %llu tx #%u first MI frame +%llu ms after the update\n",
          (unsigned long long)(now / 1000), itlSvcUpdates,
          (unsigned long long)((now - itlSvcLastUpdateUS) / 1000));
}
// ItlIwx.cpp, -awdlschedawdloff: macOS's latest setAWDL_SYNC_ENABLED value, 1 on / 0 off (also
// before the first request). macOS disables AWDL when nothing uses it.
volatile uint32_t awdlSyncOn;
// -awdlinfrastats, off by default: report station traffic to IO80211's interface monitor,
// which macOS's AWDL scheduler reads (IO80211AWDLPeerManager::gatherInfraStats) to distinguish idle
// from busy Wi-Fi. The driver never fed it, so macOS always saw 0 packets and planned "Data + Infra
// Idle" (24% Wi-Fi). Once a second, en0's packet and byte-counter deltas go to
// IO80211SkywalkInterface::recordInputPacket and recordOutputPacket (best effort), which increment
// those reporters. Both symbols are exported by IO80211Family on every target
// (26.7.x, 15.8.x, 14.x) and are called directly, not via vtable.
extern IOReturn
itlRecordInputPacket(IO80211SkywalkInterface *, int,
                     int) __asm__("__ZN23IO80211SkywalkInterface17recordInputPacketEii");
extern IOReturn itlRecordOutputPacket(IO80211SkywalkInterface *, int, int, int) __asm__(
    "__ZN23IO80211SkywalkInterface18recordOutputPacketE17apple80211_wme_acii");
static int itlInfraStatsState; // 0 not read yet, 1 off, 2 on
static bool itlInfraStatsPrimed;
static uint64_t itlInfraLastPkIn, itlInfraLastByIn, itlInfraLastPkOut, itlInfraLastByOut;
static uint64_t itlInfraSumPkIn, itlInfraSumByIn, itlInfraSumPkOut, itlInfraSumByOut;
// Unicast only. Testing also saw broadcast and multicast (about 180 packets/s at idle on a busy
// network), which pinned macOS in "Infra Priority" (threshold 50 per check). multicasts_in/_out
// count broadcast and multicast; byte counts are scaled by the unicast packet share.
static uint64_t itlInfraLastMcIn, itlInfraLastMcOut, itlInfraSumMcIn, itlInfraSumMcOut;
static uint32_t itlInfraTicks, itlInfraStatFails;
// -awdlawstart, with ItlIwx.cpp building the payload: a watchdog-work-loop timer posts
// APPLE80211_M_AWDL_AVAILABILITY_WINDOW_START on the AWDL interface at every extended AW of the
// follower clock.
extern bool activityWindowStart(uint8_t *out36, uint64_t *nextInUS);
extern bool activityWindowEnd(uint8_t *out, size_t length);
static int itlAwStartState; // 0 not read yet, 1 off, 2 on
static IOTimerEventSource *itlAwStartTimer;
static uint32_t itlAwStartPosted, itlAwStartIdle, itlAwStartWatch;
// -awdlstats: AWDL RX counters for macOS. IO80211's AWDL data-mode monitor
// (IO80211AWDLPeerManager::monitorAWDLDataMode) reads RX/TX packet counters from the AWDL peer
// manager state. Our AWDL RX (bypassing IO80211PeerManager::inputPacket) and injected TX (bypassing
// preQueuePacket / getUnicastPackets) skip IO80211's peer-manager data path, so macOS saw ~0
// AirDrop packets. macOS logs proved it: monitorAWDLDataMode saw Rx~1000/AW but Tx 0 (the earlier
// "TX counted natively" note was wrong). Writing the counters through
// IO80211SkywalkInterface::updateInterfaceDataStats overwrote ~30 live accounting fields, and zeros
// stalled Mac-to-iPhone sends. Instead, add our RX/TX deltas to the two packet counters, matching
// inputPacket / preQueuePacket's `incl`: interface +0x120 -> +0x28 = AWDL peer manager, +0x18 = its
// state; RX +0x79c, TX +0x7b0 on 26.7.x (Tahoe); RX +0x78c, TX +0x7a0 on 15.8.x (Sequoia). Derived
// from disassembly of updateInterfaceDataStats, updateLocalCounters, inputPacket and
// preQueuePacket. Supported-build audit (2026-11-23): the interface-to-peer-manager step is
// IO80211SkywalkInterface::getPeerManager(), now called directly (it varies: +0x120 -> +0x28 on
// Tahoe 26.7.2/26.7.3, +0x110 -> +0x28 on Sequoia 15.8/15.8.3, +0x110 -> +0x30 on Sonoma 14.8.9).
// Previously Tahoe's +0x120 was used everywhere, wrong on Sequoia. The state is peer manager +0x18
// everywhere; RX/TX come from IO80211PeerManager::inputPacket / preQueuePacket per build.
extern bool dataCounts(uint32_t *rxPkts, uint32_t *txPkts);
extern bool buildVerified();
extern bool buildForced();
// IO80211SkywalkInterface::getPeerManager() is exported and non-virtual (on Tahoe "mov
// 0x120(%rdi),%rax; mov 0x28(%rax),%rax"), as is IO80211AWDLPeerManager's vtable (exported on every
// checked build, 14.8.3 through 26.7.3). Counters are written only when the returned object's
// vtable matches, so a moved layout on an unverified build disables them instead.
extern "C" void *itlSkywalkGetPeerManager(void *interface) __asm__(
    "__ZN23IO80211SkywalkInterface14getPeerManagerEv");
extern const uintptr_t skyNativeAWDLPeerManagerVtable[] __asm__("__ZTV22IO80211AWDLPeerManager");
extern "C" int itlAWDLSetPeerTrafficRegistration(void *, apple80211_awdl_peer_traffic_registration *)
    __asm__("__ZN22IO80211AWDLPeerManager30setAwdlPeerTrafficRegistrationEP41apple80211_awdl_peer_traffic_registration");
// The real-time group API of IO80211Family (26.7.3). A peer exists in the manager's cache, carries
// three state bits (RTG TLV present, RTG peer, role), and is then added to the group. Apple's
// stack arrives at the same end state by parsing the peer's own RTG TLV; iOS never sends one to
// this driver, so the bits are supplied here and native builds the member from them.
extern "C" void *itlRtgFindPeer(void *peerManager, uint8_t *address)
    __asm__("__ZN18IO80211PeerManager8findPeerEPh");
extern "C" void *itlRtgCreatePeer(const uint8_t *address, void *peerManager)
    __asm__("__ZN15IO80211AWDLPeer21withAddressAndManagerEPKhP22IO80211AWDLPeerManager");
extern "C" void itlRtgAddPeerToCache(void *peerManager, uint8_t *address)
    __asm__("__ZN22IO80211AWDLPeerManager14addPeerToCacheEPh");
extern "C" void itlRtgPeerSetTlvPresent(void *peer, bool present)
    __asm__("__ZN15IO80211AWDLPeer16setRTGTLVPresentEb");
extern "C" void itlRtgPeerSetIsRtgPeer(void *peer, bool isPeer)
    __asm__("__ZN15IO80211AWDLPeer10setRTGPeerEb");
extern "C" void itlRtgPeerSetRole(void *peer, uint32_t role)
    __asm__("__ZN15IO80211AWDLPeer20setRealTimeGroupRoleE7rtgRole");
extern "C" void itlRtgRemovePeerFromGroup(void *peerManager, void *peer, bool disable)
    __asm__("__ZN22IO80211AWDLPeerManager27removePeerFromRealTimeGroupEP15IO80211AWDLPeerb");
extern "C" void itlRtgSetActiveState(void *peerManager, bool active)
    __asm__("__ZN22IO80211AWDLPeerManager27setRealTimeGroupActiveStateEb");
extern "C" void itlRtgAddPeerToGroup(void *peerManager, void *peer, uint32_t role, uint32_t type)
    __asm__("__ZN22IO80211AWDLPeerManager22addPeerToRealTimeGroupEP15IO80211AWDLPeer7rtgRole11rtgPeerType");
#if __IO80211_TARGET == __MAC_26_0
static constexpr size_t kItlAwdlPmRxOff = 0x79c, kItlAwdlPmTxOff = 0x7b0;
#elif __IO80211_TARGET == __MAC_15_2
static constexpr size_t kItlAwdlPmRxOff = 0x78c, kItlAwdlPmTxOff = 0x7a0;
#elif __IO80211_TARGET == __MAC_14_4
static constexpr size_t kItlAwdlPmRxOff = 0x77c, kItlAwdlPmTxOff = 0x790;
#else
static constexpr size_t kItlAwdlPmRxOff = 0, kItlAwdlPmTxOff = 0;
#endif
static int itlAwdlStatsState; // 0 not read yet, 1 off, 2 on
static uint32_t itlAwdlStatsCalls, itlAwdlStatsLastRx, itlAwdlStatsAdded, itlAwdlStatsNoPath,
    itlAwdlStatsWrongPm;
static uint32_t itlAwdlStatsLastTx, itlAwdlStatsAddedTx;
static bool itlAwdlStatsPrimed;
static void itlReportAWDLData(AirportItlwm *self);
static void itlAwStartFire(OSObject *owner, IOTimerEventSource *sender);
#include <IOKit/acpi/IOACPIPlatformDevice.h>
#include <AWDL/AWDLObservation.hpp>
#include <sys/_netstat.h>
#include <crypto/sha1.h>
#include <net80211/ieee80211_priv.h>
#include <net80211/ieee80211_var.h>

#include "AirportItlwmSkywalkInterface.hpp"
#include "IOPCIEDeviceWrapper.hpp"
#if defined(AWDL_NATIVE)
#include "AirportAWDLInterface.hpp"
#include <Airport/IO80211ManagementBuffer.h>
// The tested set is enabled by default since 0.7.0-alpha.2 (AWDLBuildGuard.cpp).
extern bool featureEnabled(const char *name);
extern bool featureDefaults();
#include <AWDL/AWDLManagementFrame.hpp>
#include <AWDL/AWDLLocalSchedule.hpp>
#include <AWDL/AWDLPeerProbe.hpp>
#include <AWDL/AWDLElection.hpp>
// ItlIwx.cpp: election result and clock advertised by our frames; false when disabled.
extern bool clockState(AWDL::ElectionAdvert *advert, AWDL::Clock *clock);
#include <AWDL/AWDLDataPayload.hpp>
#include <AWDL/AWDLDataFrame.hpp>
#include <Airport/IOSkywalkPacketView.h>
#include <libkern/OSDebug.h>
#include <mach/vm_param.h>
#include <sys/proc.h>
#endif

#define super IO80211Controller
OSDefineMetaClassAndStructors(AirportItlwm, IO80211Controller);
OSDefineMetaClassAndStructors(CTimeout, OSObject)
#if defined(AWDL_NATIVE)
    OSDefineMetaClassAndStructors(AWDLInterface, IO80211AWDLProtocol)
#endif

        IO80211WorkQueue *_fWorkloop;
IOCommandGate *_fCommandGate;

#if defined(AWDL_NATIVE)
IOReturn AWDLInterface::getAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *data)
{
    return nativeState.getEnabled(data);
}

// The peer cache is shared by all AWDL peers.  The native path returns the
// controller's slot count; this implementation has kMaxPeerSlots fixed at
// compile time, so report it rather than refusing the query.
IOReturn AWDLInterface::getPEER_CACHE_MAXIMUM_SIZE(apple80211_peer_cache_maximum_size *data)
{
    if (!nativeState.accept)
        return unsupported("getPEER_CACHE_MAXIMUM_SIZE");
    if (!data)
        return kIOReturnBadArgument;

    bzero(data, sizeof(*data));
    data->version = APPLE80211_VERSION;
    data->max_peers = AWDL::kMaxPeerSlots;
    return kIOReturnSuccess;
}

// Native returns version 0x0a plus two firmware capability words.  This
// controller has AWDL but no vendor-specific capability bits to advertise yet;
// returning zero words keeps the caller from enabling features the firmware
// path does not implement.
IOReturn AWDLInterface::getAWDL_DEVICE_CAPABILITIES(
    apple80211_awdl_device_capabilities *data)
{
    if (!nativeState.accept)
        return unsupported("getAWDL_DEVICE_CAPABILITIES");
    if (!data)
        return kIOReturnBadArgument;

    bzero(data, sizeof(*data));
    data->version = APPLE80211_VERSION;
    data->count = 0x0a;
    ITL_DIAG(IOLog("AirportItlwm: AWDL getDEVICE_CAPABILITIES called #%u\n", ++awdlDevCapsQueries));
    ITL_DIAG(setProperty("AWDLDeviceCapabilities", "version=10 caps=0"));
    return kIOReturnSuccess;
}

// Request 293 creates llw0, the low latency companion of awdl0. On macOS 26 the
// record is 0x18 bytes and operation 1 means create, 0 destroy; the BSD name
// comes back at +8. llw0 is an IO80211InfraProtocol (role 2, id 9), not a role 9
// virtual interface, so it has its own class rather than attachVirtualInterface.
IOReturn AWDLInterface::setCOMPANION_SKYWALK_IF_CREATE(
    apple80211_companion_skywalk_if_create *data)
{
    if (data == nullptr)
        return kIOReturnBadArgument;

#if !defined(ITL_AWDL_LLW)
    (void)data;
    return kIOReturnUnsupported;
#else
    IO80211Controller *controller =
        OSDynamicCast(IO80211Controller, getProvider());
    if (controller == nullptr)
        return kIOReturnNotReady;

    if (data->operation == 1)
    {
        ++companionCreateRequests;
        ITL_DIAG(setProperty("LLWCompanionCreateRequests", (unsigned long long)companionCreateRequests, 32));
        if (companionInterface != nullptr)
        {
            snprintf(data->bsdName, sizeof(data->bsdName), "%s", companionInterface->bsdName());
            return kIOReturnSuccess;
        }

        // The companion must use awdl0's current link-layer address, not the
        // controller's factory address. The family binds the low-latency
        // Skywalk link to the parent netif by that address; a mismatch leaves
        // llw0 registered but unable to assign the camera's UDP flows.
        ether_addr address = {};
        bool haveAddress = false;
        ifnet_t parentIf = getBSDInterface();
        if (parentIf != nullptr &&
            ifnet_lladdr_copy_bytes(parentIf, address.octet, sizeof(address.octet)) == 0 &&
            memcmp(address.octet, "\0\0\0\0\0\0", sizeof(address.octet)) != 0)
            haveAddress = true;
        if (!haveAddress)
        {
            memcpy(address.octet, localFrameAddress, sizeof(address.octet));
            if (memcmp(address.octet, "\0\0\0\0\0\0", sizeof(address.octet)) == 0)
            {
                IOEthernetAddress hardware;
                bzero(&hardware, sizeof(hardware));
                if (controller->getHardwareAddress(&hardware) != kIOReturnSuccess)
                    return kIOReturnNotReady;
                memcpy(address.octet, hardware.bytes, sizeof(address.octet));
            }
        }

        auto *created = new ItlLLWInterface;
        if (created == nullptr || !created->init())
        {
            if (created != nullptr)
                created->release();
            companionLastResult = kIOReturnNoMemory;
            ITL_DIAG(setProperty("LLWCompanionLastResult", (unsigned long long)companionLastResult, 32));
            ITL_DIAG(setProperty("LLWCompanionState", "init-failed"));
            return kIOReturnNoMemory;
        }

        const IOReturn result = created->bringUp(controller, queueWorkLoop, this, address, 1);
        if (result != kIOReturnSuccess)
        {
            created->release();
            companionLastResult = result;
            ITL_DIAG(setProperty("LLWCompanionLastResult", (unsigned long long)companionLastResult, 32));
            ITL_DIAG(setProperty("LLWCompanionState", "bringup-failed"));
            return result;
        }

        companionInterface = created;
        snprintf(data->bsdName, sizeof(data->bsdName), "%s", created->bsdName());
        companionLastResult = kIOReturnSuccess;
        ITL_DIAG(setProperty("LLWCompanionLastResult", (unsigned long long)companionLastResult, 32));
        ITL_DIAG(setProperty("LLWCompanionState", "created"));
        ITL_DIAG(setProperty("LLWCompanionBSDName", created->bsdName()));
        return kIOReturnSuccess;
    }

    if (data->operation == 0)
    {
        ++companionDestroyRequests;
        ITL_DIAG(setProperty("LLWCompanionDestroyRequests", (unsigned long long)companionDestroyRequests, 32));
        destroyCompanion();
        companionLastResult = kIOReturnSuccess;
        ITL_DIAG(setProperty("LLWCompanionLastResult", (unsigned long long)companionLastResult, 32));
        ITL_DIAG(setProperty("LLWCompanionState", "destroyed"));
        return kIOReturnSuccess;
    }

    companionLastResult = kIOReturnBadArgument;
    ITL_DIAG(setProperty("LLWCompanionLastResult", (unsigned long long)companionLastResult, 32));
    return kIOReturnBadArgument;
#endif

}

void AWDLInterface::destroyCompanion()
{
#if defined(ITL_AWDL_LLW)
    if (companionInterface == nullptr)
        return;
    companionInterface->tearDown();
    companionInterface->release();
    companionInterface = nullptr;
#endif

}

// The LLW TLV record is built by the native setter from the same fields this
// record exposes. This driver has no separate low-latency firmware scheduler,
// so keep the request intact and return it on get; the AWDL scheduler remains
// the actual radio owner.
IOReturn AWDLInterface::setLLW_PARAMS(apple80211_llw_params *data)
{
    return storeRequested(requestedLLWParams, data, "LLW_PARAMS");
}

IOReturn AWDLInterface::getLLW_PARAMS(apple80211_llw_params *data)
{
    apple80211_llw_params fallback = {};
    fallback.version = APPLE80211_VERSION;
    return readRequestedOrDefault(requestedLLWParams, data, fallback);
}

namespace {
uint16_t awdlFrequencyForChannel(uint16_t channel)
{
    if (channel == 0)
        return 0;
    if (channel == 14)
        return 2484;
    if (channel < 32)
        return static_cast<uint16_t>(2412 + 5 * (channel - 1));
    return static_cast<uint16_t>(5000 + 5 * channel);
}
}

// macOS fills the request rows with the channels it wants sampled.  Preserve
// that order, then clear and answer each row; no CCA accumulator is maintained
// here, so the occupancy words stay zero instead of carrying invented values.
IOReturn AWDLInterface::getAWDL_CCA(apple80211_awdl_cca *data)
{
    if (!nativeState.accept)
        return unsupported("getAWDL_CCA");
    if (!data)
        return kIOReturnBadArgument;

    const uint16_t count = data->count;
    if (count > 16)
        return kIOReturnBadArgument;

    uint16_t requested[16] = {};
    for (uint16_t index = 0; index < count; ++index) {
        const uint8_t *row = reinterpret_cast<const uint8_t *>(data) +
                             8 + index * sizeof(apple80211_awdl_cca_entry);
        memcpy(&requested[index], row + 0x14, sizeof(requested[index]));
    }

    bzero(data, sizeof(*data));
    data->version = APPLE80211_VERSION;
    data->count = count;
    for (uint16_t index = 0; index < count; ++index) {
        data->entries[index].channel = requested[index];
        data->entries[index].frequency = awdlFrequencyForChannel(requested[index]);
    }
    return kIOReturnSuccess;
}

IOReturn AWDLInterface::getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES(apple80211_awdl_cap *data)
{
    if (!nativeState.accept)
        return unsupported("getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES");
    if (!data)
        return kIOReturnBadArgument;
    // This build claims no secondary-payload capability.
    bzero(data, sizeof(*data));
    data->version = APPLE80211_VERSION;
    return kIOReturnSuccess;
}

// macOS's result after each election (programChipWithNewMaster): hop count, root and metrics. The
// follower adopts macOS's choice like a real Mac's firmware, rather than its own election winner.
IOReturn AWDLInterface::setAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *data)
{
    if (!nativeState.accept)
        return unsupported("setAWDL_ELECTION_PARAMS");
    if (!data)
        return kIOReturnBadArgument;
    ++awdlMacChoiceParams;
    if (AWDL::parseMacOSElectionParams(reinterpret_cast<const uint8_t *>(data),
                                          AWDL::kMacOSElectionParamsLength,
                                          &awdlMacChoiceWork, macChoiceNowMicroseconds()))
        macChoicePublish();
    else
        ++awdlMacChoiceRejected;
    return kIOReturnSuccess;
}

// Mirror of macOS's own election result.  The native getter writes the same
// 0x24-byte record that setAWDL_ELECTION_PARAMS parsed, so report the latest
// accepted choice rather than synthesising a second election view.
IOReturn AWDLInterface::getAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *data)
{
    if (!nativeState.accept)
        return unsupported("getAWDL_ELECTION_PARAMS");
    if (!data)
        return kIOReturnBadArgument;

    bzero(data, sizeof(*data));
    data->version = APPLE80211_VERSION;
    data->type = 1;

    AWDL::MacOSElectionChoice choice = {};
    for (unsigned attempt = 0; attempt < 3; ++attempt)
    {
        const uint32_t before = awdlMacChoiceVersion;
        if (before & 1)
            continue;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        memcpy(&choice, &awdlMacChoice, sizeof(choice));
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (before == awdlMacChoiceVersion)
            break;
    }

    if (choice.valid)
    {
        data->election_id = choice.electionId;
        data->hop_count = static_cast<uint8_t>(choice.hopCount);
        memcpy(data->root, choice.root, sizeof(data->root));
        data->root_metric = choice.rootMetric;
        data->self_metric = choice.selfMetric;
    }
    return kIOReturnSuccess;
}

// The parent macOS elected when it is another device, with its sync and election fields; sent just
// before ELECTION_PARAMS. This was refused previously, which IO80211 logged as "AWDL can't send
// AWDL_ADVERTISERS for parent", then continued.
IOReturn AWDLInterface::setAWDL_AWDL_ADVERTISERS(awdl_peer_advert_add *data)
{
    if (!nativeState.accept)
        return unsupported("setAWDL_AWDL_ADVERTISERS");
    if (!data)
        return kIOReturnBadArgument;
    ++awdlMacChoiceAdvertisers;
    if (AWDL::parseMacOSAdvertisers(reinterpret_cast<const uint8_t *>(data),
                                       AWDL::kMacOSAdvertisersLength, &awdlMacChoiceWork,
                                       macChoiceNowMicroseconds()))
        macChoicePublish();
    else
        ++awdlMacChoiceRejected;
    return kIOReturnSuccess;
}

// IO80211's determineAndSetEdgeRssiThreshold (26.7.2) sends the threshold at +0x10 of a
// 20-byte buffer (our header struct ends at 16): -70 dBm normally, -78 with single-stream/AirPlay
// services.
IOReturn
AWDLInterface::setAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *data)
{
    const IOReturn result = storeRequested(requested_AWDL_ELECTION_RSSI_THRESHOLDS, data,
                                           "AWDL_ELECTION_RSSI_THRESHOLDS");
    if (result == kIOReturnSuccess && data)
    {
        int32_t threshold;
        memcpy(&threshold, reinterpret_cast<const uint8_t *>(data) + 0x10, sizeof(threshold));
        if (threshold >= -100 && threshold <= -30)
        {
            awdlElectionRssiFromMacOS = threshold;
            ITL_DIAG(setProperty("AWDLElectionRssiThreshold", uint64_t(uint32_t(threshold)), 32));
        }
    }
    return result;
}

#if ITL_DIAG_ENABLED
static void logRtgSideCarState(const char *tag, void *peerManager)
{
    char value[256];
    char key[64];
    snprintf(key, sizeof(key), "ItlwmRTGSideCar_%s", tag);
    if (peerManager == nullptr) {
        snprintf(value, sizeof(value), "peerManager=null");
    } else {
        uint8_t *base = *reinterpret_cast<uint8_t **>(
            reinterpret_cast<uint8_t *>(peerManager) + 0x20);
        if (base == nullptr) {
            snprintf(value, sizeof(value), "base=null");
        } else {
            void *sidecarPeer = *reinterpret_cast<void **>(base + 0x40c8);
            const uint8_t sidecarFlag = base[0x3f32];
            const uint8_t realtimeFlag = base[0xfba2];
            if (sidecarPeer == nullptr) {
                snprintf(value, sizeof(value),
                         "flag3f32=%u realtimeFba2=%u peer=null", sidecarFlag, realtimeFlag);
            } else {
                uint8_t *peerBase = *reinterpret_cast<uint8_t **>(
                    reinterpret_cast<uint8_t *>(sidecarPeer) + 0x20);
                if (peerBase == nullptr) {
                    snprintf(value, sizeof(value),
                             "flag3f32=%u realtimeFba2=%u peer=%p peerBase=null",
                             sidecarFlag, realtimeFlag, sidecarPeer);
                } else {
                    snprintf(value, sizeof(value),
                             "flag3f32=%u realtimeFba2=%u peer=%p cap49=%u "
                             "mac10=%02x:%02x:%02x:%02x:%02x:%02x mac18=%02x:%02x:%02x:%02x:%02x:%02x",
                             sidecarFlag, realtimeFlag, sidecarPeer, peerBase[0x49],
                             peerBase[0x10], peerBase[0x11], peerBase[0x12],
                             peerBase[0x13], peerBase[0x14], peerBase[0x15],
                             peerBase[0x18], peerBase[0x19], peerBase[0x1a],
                             peerBase[0x1b], peerBase[0x1c], peerBase[0x1d]);
                }
            }
        }
    }
    ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty(key, value));
    if (strcmp(tag, "before") == 0)
        ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("ItlwmRTGSideCarBefore", value));
    else if (strcmp(tag, "after") == 0)
        ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("ItlwmRTGSideCarAfter", value));
}
#endif

// Peer currently being served by a real-time traffic registration; the receive path watches it.
static uint8_t awdlRtPeerAddr[6];
static bool awdlRtPeerValid;
// The registration name macOS itself asked for ("sidecar", "MPRemoteCamera", ...); the LLW
// companion re-injects the registration with the served peer, so it must carry the same name.
static char awdlRtRegName[33];
static size_t awdlRtRegNameLen;
// Self-built real-time group state: the served peer becomes a member once it addresses a frame to
// this interface, which is what the native status machine waits for and never receives here.
bool awdlRtgSelfConfirmed;
uint64_t awdlRtgLastConfirmUS;
static uint32_t rtgConfirmCount;

// After a real-time registration the group exists slightly before the peer can see it: the UMI
// body native builds inside the registration carries TLV 0x1f with an empty group, and the RTG
// TLV only reaches the air about a second later. This window lets the cached UMI be re-offered
// from the sync path (the same path that sends it the first time) so the peer gets an offer that
// matches a group it can already see. Never enters native code.
uint64_t awdlUmiResendUntilUS;

extern "C" void itlAwdlOpenUmiResendWindow(void)
{
    awdlUmiResendUntilUS = uptimeMicroseconds() + 4000000ULL;
    ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("AWDLUmiResendWindow",
                                                    static_cast<uint32_t>(1), 32));
}

// One ensemble start gets exactly one "peer acked" report. Every further UMI we send while the
// session is already up is a keep-alive; answering it again rewrites [iface+0x102ac] to 2 after
// the start path has moved past it, and then DISABLE cannot set WAIT (native refuses 2 -> 1) and
// the teardown dies with "Stop Failure". The latch is cleared only by a new registration.
static bool awdlUmiAckLatchDone;

extern "C" void itlAwdlResetUmiAckLatch(void)
{
    awdlUmiAckLatchDone = false;
    ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("AWDLUmiAckLatched",
                                                    static_cast<uint32_t>(0), 32));
}

// A teardown registration is the only moment the ensemble state word may be touched. Once the
// start ack has gone out it sits at 2 for the life of the group — that is what native's Done
// bookkeeping expects, and writing 0 while the group is live makes the manager remove the peer
// ("Request to remove all RTG Peers", 22:37:55). At teardown, however, native's stop path needs
// to move it to WAIT(1), which setEnsembleUMIStatus refuses while it reads 2, so the stop dies with
// "Stop Failure, umi: c000000" and the peer stays in the RTG. Put the word back to the idle value
// that the fully native path would have left behind, immediately before the stop is forwarded.
extern "C" void itlClearEnsembleStateOnTeardown(void *peerManager)
{
    if (!peerManager)
        return;
    uint8_t *base =
        *reinterpret_cast<uint8_t **>(reinterpret_cast<uint8_t *>(peerManager) + 0x20);
    if (base == nullptr)
    {
        ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("AWDL_RTGStateBeforeClear",
                                                        (uint32_t)0xffffffffu, 32));
        return;
    }
    volatile uint32_t *ensembleState = reinterpret_cast<volatile uint32_t *>(base + 0x102ac);
    const uint32_t before = *ensembleState;
    if (before == 2u)
        *ensembleState = 0u;
    ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("AWDL_RTGStateBeforeClear", before, 32));
    ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("AWDL_RTGStateAfterClear", *ensembleState, 32));
} 

// The group is live only while the served peer keeps answering. Both the advertised slot and the
// realtime flag are derived from that, so they vanish once the registration or the peer goes away.
bool itlAwdlRtgActive(uint64_t nowUS)
{
    return awdlRtgLastConfirmUS != 0 && nowUS > awdlRtgLastConfirmUS &&
        nowUS - awdlRtgLastConfirmUS < 4000000ULL;
}

// The peer (and the name) the latest active traffic registration asked us to serve. The LLW
// companion reads it so its injected registration targets the live session peer — the iPad
// during Sidecar — instead of a hardcoded address.
bool itlAwdlRtServedPeer(uint8_t out[6], char *nameOut, size_t nameCap, size_t *nameLenOut)
{
    if (!awdlRtPeerValid)
        return false;
    memcpy(out, awdlRtPeerAddr, 6);
    if (nameOut && nameCap) {
        const size_t len = awdlRtRegNameLen < nameCap - 1 ? awdlRtRegNameLen : nameCap - 1;
        memcpy(nameOut, awdlRtRegName, len);
        nameOut[len] = 0;
    }
    if (nameLenOut)
        *nameLenOut = awdlRtRegNameLen;
    return true;
}

// The registration name alone, even when its address is zero. It is what tells the LLW companion
// which session is being served ("sidecar" vs a camera group).
bool itlAwdlRtName(char *out, size_t cap)
{
    if (!out || cap == 0 || awdlRtRegNameLen == 0)
        return false;
    const size_t len = awdlRtRegNameLen < cap - 1 ? awdlRtRegNameLen : cap - 1;
    memcpy(out, awdlRtRegName, len);
    out[len] = 0;
    return true;
}

// The transmitter of the most recent AWDL frame addressed to this interface. The traffic
// registration macOS sends carries a zero peer address here, so this is the only runtime source
// for the identity an RTG session is about: the station on the other end of llw0.
static uint8_t awdlRxPeerAddr[6];
static uint64_t awdlRxPeerUS;
static bool awdlRxPeerValid;

bool itlAwdlRxPeer(uint8_t out[6], uint64_t maxAgeUS, uint64_t *ageUS)
{
    const uint64_t now = uptimeMicroseconds();
    if (!awdlRxPeerValid || now < awdlRxPeerUS)
        return false;
    const uint64_t age = now - awdlRxPeerUS;
    if (ageUS)
        *ageUS = age;
    if (age > maxAgeUS)
        return false;
    memcpy(out, awdlRxPeerAddr, sizeof(awdlRxPeerAddr));
    return true;
}

// Put a peer into the native real-time group from the driver side. The three bits
// startRealTimeGroupSessionWith checks are normally written by parseAWDLRealTimeGroupTLV from the
// peer's own RTG TLV; when the peer never sends one, supplying them here leaves native with the
// same end state and lets it build the member. Returns the promoted peer, null if it could not be
// cached.
// Group membership is native's own job: IO80211AWDLPeerManager::handleEnsembleTrafficReg already
// creates the RTG id, sends the real-time UMI and adds its own sidecar peer. Anything done here runs
// in parallel with that flow, and the duplicate membership made native report "has no RTG TLV" and
// drop the group. So this hook only observes; the peer, the id and the membership all stay native's.
// Group membership is native's own job: IO80211AWDLPeerManager::handleEnsembleTrafficReg already
// creates the RTG id, sends the real-time UMI and adds its own sidecar peer. Duplicating that here
// ran in parallel with native's flow and made it report "has no RTG TLV" and drop the group. The
// peer, the id and the membership therefore all stay with native; this hook only reports.
void *itlAwdlPromotePeerToRtg(void *peerManager, const uint8_t *address, uint32_t role, uint32_t type)
{
    (void)peerManager;
    (void)address;
    (void)role;
    (void)type;
    ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("AWDL_RTGPromoteStage", "native-owned"));
    return nullptr;
}

IOReturn
AWDLInterface::setAWDL_PEER_TRAFFIC_REGISTRATION(apple80211_awdl_peer_traffic_registration *data)
{
    if (!nativeState.accept)
        return unsupported("setAWDL_PEER_TRAFFIC_REGISTRATION");
    // The structure is opaque here. Keep the registration alive: IO80211 uses the
    // returned status to decide whether Sidecar's real-time traffic may stay on AWDL
    // (#42). The embedded pointer is neither read nor retained.
    if (data == nullptr)
        return kIOReturnBadArgument;
    ITL_DIAG(IOLog("AirportItlwm: RTG traffic reg active=%u addr=%02x:%02x:%02x:%02x:%02x:%02x version=%u name=%.32s\n",
          data->active, data->addr[0], data->addr[1], data->addr[2], data->addr[3], data->addr[4],
          data->addr[5], data->version, data->name));
    static uint32_t rtgCallIndex;
    const uint32_t callIndex = rtgCallIndex++;
    {
        char name[40];
        char addr[40];
        uint32_t len = data->name_len;
        if (len > 32)
            len = 32;
        snprintf(name, sizeof(name), "%.*s", (int)len, data->name);
        snprintf(addr, sizeof(addr), "%02x:%02x:%02x:%02x:%02x:%02x",
                 data->addr[0], data->addr[1], data->addr[2],
                 data->addr[3], data->addr[4], data->addr[5]);
        ITL_DIAG(setProperty("AWDL_RTGCallCount", rtgCallIndex, 32));
        const bool addrLive = data->addr[0] || data->addr[1] || data->addr[2] ||
                              data->addr[3] || data->addr[4] || data->addr[5];
        if (!data->active && awdlRtPeerValid &&
            memcmp(awdlRtPeerAddr, data->addr, sizeof(awdlRtPeerAddr)) == 0)
        {
            // Registration torn down: drop the group now instead of waiting out the TTL.
            awdlRtgLastConfirmUS = 0;
            awdlRtgSelfConfirmed = false;
            awdlRtPeerValid = false;
            awdlRtRegNameLen = 0;
        }
        if (data->active && addrLive)
        {
            AWDL::touchRealtime(uptimeMicroseconds());
            memcpy(awdlRtPeerAddr, data->addr, sizeof(awdlRtPeerAddr));
            awdlRtPeerValid = true;
        }
        // The name is the session's identity and it outlives the address: on 26.7.3 every
        // registration arrives with addr = 00:00:00:00:00:00 (and the active word reads zero
        // too), so hanging the name off the address test threw it away and left the LLW
        // companion classifiying an unnamed session. Same validity rule as the IOCTL path:
        // 0 < name_len <= name buffer.
        if (data->name_len > 0 && data->name_len <= sizeof(data->name)) {
            const size_t len = data->name_len <= 32 ? data->name_len : 32;
            memcpy(awdlRtRegName, data->name, len);
            awdlRtRegName[len] = 0;
            awdlRtRegNameLen = len;
        }
        ITL_DIAG(setProperty("AWDL_RTGNameActual", name));
        ITL_DIAG(setProperty("AWDL_RTGActiveActual", data->active, 32));
        ITL_DIAG(setProperty("AWDL_RTGAddrActual", addr));
        ITL_DIAG(setProperty("AWDL_RTGVersActual", data->version, 32));
#if ITL_DIAG_ENABLED
        if (callIndex < 2) {
            char key[40];
            snprintf(key, sizeof(key), "AWDL_RTG%uName", callIndex);
            ITL_DIAG(setProperty(key, name));
            snprintf(key, sizeof(key), "AWDL_RTG%uActive", callIndex);
            ITL_DIAG(setProperty(key, data->active, 32));
            snprintf(key, sizeof(key), "AWDL_RTG%uAddr", callIndex);
            ITL_DIAG(setProperty(key, addr));
            snprintf(key, sizeof(key), "AWDL_RTG%uVersion", callIndex);
            ITL_DIAG(setProperty(key, data->version, 32));
        }
#endif
#if ITL_DIAG_ENABLED
        // Native reads the registration's reserved2 dword (struct offset 0xac) as the UMI
        // option mask the ensemble start has to see echoed by the peer, and logs
        // "waiting for UMIStatus umi: <mask>" when the echo never arrives. macOS sends
        // Set(hint=40) then Set(hint=0) before the Clear and each carries a different
        // mask, so keeping only the last registration hides the Set values. Record all
        // three reserved2 words per call in a 4-slot ring for read-only diagnosis.
        uint32_t umiOpt0 = 0, umiOpt1 = 0, umiOpt2 = 0;
        memcpy(&umiOpt0, data->reserved2 + 0, sizeof(umiOpt0));
        memcpy(&umiOpt1, data->reserved2 + 4, sizeof(umiOpt1));
        memcpy(&umiOpt2, data->reserved2 + 8, sizeof(umiOpt2));
        ITL_DIAG(setProperty("AWDL_RTGUmiOpt", umiOpt0, 32));
        ITL_DIAG(setProperty("AWDL_RTGUmiOpt2", umiOpt1, 32));
        ITL_DIAG(setProperty("AWDL_RTGUmiOpt3", umiOpt2, 32));
        {
            char key[24];
            char value[112];
            const unsigned slot = callIndex % 4;
            snprintf(key, sizeof(key), "AWDL_RTGHist%u", slot);
            snprintf(value, sizeof(value), "i=%u n=%s a=%u u=%08x u2=%08x u3=%08x",
                     callIndex, name, data->active, umiOpt0, umiOpt1, umiOpt2);
            ITL_DIAG(setProperty(key, value));
        }
#endif
    }
    void *peerManager = itlSkywalkGetPeerManager(
        static_cast<IO80211SkywalkInterface *>(this));
    if (peerManager == nullptr) {
        ITL_DIAG(setProperty("AWDL_RTGTrafficManager", "not-published"));
        return kIOReturnNotReady;
    }
    // The peer this registration is for. macOS hands the driver addr = 00:00:00:00:00:00 (seen on
    // 26.7.3) — or, when it is filled in, an address that is not in the peer cache. Native resolves
    // the peer by findPeer(addr), so either way the registration is rejected before any group work.
    // The address is a runtime fact only the receive path has: the station that addresses its AF
    // frames to this interface. It is stamped in only when the caller's address does not resolve,
    // so a live camera registration keeps the address macOS chose.
    if (data->active) {
        void *peer = itlRtgFindPeer(peerManager, data->addr);
        if (peer == nullptr) {
            uint8_t peerAddr[6];
            uint64_t ageUS = 0;
            if (itlAwdlRxPeer(peerAddr, 30000000ULL, &ageUS) &&
                memcmp(peerAddr, data->addr, sizeof(peerAddr)) != 0)
            {
                memcpy(data->addr, peerAddr, sizeof(peerAddr));
                ITL_DIAG(setProperty("AWDL_RTGAddrSource", "rx-peer"));
                ITL_DIAG(setProperty("AWDL_RTGRxPeerAgeUS", ageUS, 64));
                peer = itlRtgFindPeer(peerManager, data->addr);
            } else {
                ITL_DIAG(setProperty("AWDL_RTGAddrSource", "caller-unresolved"));
            }
        } else {
            ITL_DIAG(setProperty("AWDL_RTGAddrSource", "caller"));
        }
        // That address is the key of the native peer cache: a peer that was never cached cannot be
        // resolved, so it is created here before native looks it up.
        if (peer == nullptr) {
            void *created = itlRtgCreatePeer(data->addr, peerManager);
            ITL_DIAG(setProperty("AWDL_RTGPeerCreated", (unsigned long long)(uintptr_t)created, 64));
            itlRtgAddPeerToCache(peerManager, data->addr);
            peer = itlRtgFindPeer(peerManager, data->addr);
        }
        ITL_DIAG(setProperty("AWDL_RTGNativePeer", (unsigned long long)(uintptr_t)peer, 64));
    } else {
        // A Clear carries the same unresolved address the Set did, so native's findPeer misses and
        // the teardown is refused (result != kIOReturnSuccess). The registration then stays "done"
        // in IO80211 and the far end never issues a new Set. Resolve the same address the Set path
        // resolves, in the same order.
        const bool addrZero = !(data->addr[0] | data->addr[1] | data->addr[2] |
                                data->addr[3] | data->addr[4] | data->addr[5]);
        if (addrZero && awdlRtPeerValid)
        {
            memcpy(data->addr, awdlRtPeerAddr, sizeof(awdlRtPeerAddr));
            ITL_DIAG(setProperty("AWDL_RTGAddrSource", "stored-peer"));
        }
        else if (addrZero || itlRtgFindPeer(peerManager, data->addr) == nullptr)
        {
            uint8_t peerAddr[6];
            uint64_t ageUS = 0;
            if (itlAwdlRxPeer(peerAddr, 30000000ULL, &ageUS))
            {
                memcpy(data->addr, peerAddr, sizeof(peerAddr));
                ITL_DIAG(setProperty("AWDL_RTGAddrSource", "rx-peer"));
                ITL_DIAG(setProperty("AWDL_RTGRxPeerAgeUS", ageUS, 64));
            }
            else
            {
                ITL_DIAG(setProperty("AWDL_RTGAddrSource", "inactive"));
            }
        }
        else
        {
            ITL_DIAG(setProperty("AWDL_RTGAddrSource", "caller"));
        }
        void *clearPeer = itlRtgFindPeer(peerManager, data->addr);
        ITL_DIAG(setProperty("AWDL_RTGClearPeer", (unsigned long long)(uintptr_t)clearPeer, 64));
    }
    // IO80211 hands the driver a zero-initialized registration (version 0) and
    // Apple's own driver stamps the native version before forwarding it to the
    // peer manager. The native entry rejects version 0 with kIOReturnNotPermitted,
    // so stamp it here and restore the caller's value afterwards.
    const uint32_t callerVersion = data->version;
    {
        const uint8_t *raw = reinterpret_cast<const uint8_t *>(data);
        char hex[512];
        size_t used = 0;
        for (size_t i = 0; i < 0xb8 && used + 3 < sizeof(hex); ++i)
            used += snprintf(hex + used, sizeof(hex) - used, "%02x", raw[i]);
        ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("AWDL_RTGRegBytes", hex));
    }
    ITL_DIAG(setProperty("AWDL_RTGOriginalVersion", callerVersion, 32));
    ITL_DIAG(setProperty("AWDL_RTGNameLen", data->name_len, 32));
    ITL_DIAG(setProperty("AWDL_RTGActive", data->active, 32));
    data->version = 1;
    ITL_DIAG(setProperty("AWDL_RTGLastName", data->name));
    ITL_DIAG(setProperty("AWDL_RTGLastLen", data->name_len, 32));
    ITL_DIAG(setProperty("AWDL_RTGLastActive", data->active, 32));
    ITL_DIAG_ONLY(logRtgSideCarState("before", peerManager);)
    // This virtual is the firmware half of the request only. Disassembly of 26.7.3:
    //  - the userspace entry (__ZL33setAWDL_PEER_TRAFFIC_REGISTRATION..., 0xffffff800228e759)
    //    calls IO80211AWDLPeerManager::setAwdlPeerTrafficRegistration (0x220e652) itself;
    //  - notifyRealTimeModeOnOff (0x21f6f40) calls apple80211RouteInternal(cmd, 164, iface, reg),
    //    whose handler (apple80211setAWDL_PEER_TRAFFIC_REGISTRATION, 0x226e07c) forwards straight
    //    to this virtual, so the manager can hand the real-time on/off to the driver.
    // Calling the manager here therefore re-entered it from inside its own notify path: the
    // nested call ran against a half-built group, returned an error, notifyRealTimeModeOnOff
    // aborted, addPeerToRealTimeGroup returned kIOReturnNoDevice and
    // startRealTimeGroupSessionWith rewrote that to kIOReturnIOError. That is the chain that
    // keeps [iface+0x3f32] at 0, leaves the ensemble UMIStatus unanswered and lets the 5 s
    // watchdog remove the peer. Apple's driver only applies the real-time state and reports
    // the interface capable; the manager's own registration path does the group work.
    if (data->active)
    {
        itlLLWSetRealTimeGroupState(peerManager, true);
        // Reset on enable, not on teardown (18:12 build). A session re-registers several times,
        // and the group only forms while this one registration runs; the teardown-side reset fired
        // with no registration in flight and posted a stray answer (18:25:41). Clearing here
        // instead leaves the disarmed state between sessions.
        itlAwdlResetUmiAckLatch();
    }
    else
    {
        // Teardown is the one moment the ensemble word may be moved (2026-12-08 §18): once the start
        // ack has gone out the word belongs to native's Done bookkeeping, and writing it while the
        // group is live makes the manager drop the peer 2 s later (39f31c1d). Native's stop path
        // then refuses to move 2 to WAIT and the stop dies with "Stop Failure, umi: c000000", leaving
        // the peer in the RTG. Putting the word back to the idle value right before the stop is
        // forwarded is what 821e5417 did: two entries and exits in one boot, no Stop Failure either
        // time. The 12-08 measurement also showed native had already fallen back to 0 by teardown
        // (AWDL_RTGStateBeforeClear = 0), so this write is normally a no-op.
        itlClearEnsembleStateOnTeardown(peerManager);
        // A reopen is not a reboot: this boot may build the group several times, and each start
        // needs its own answer. The latch is therefore per-registration, not per-boot — reset it
        // here as well, together with the ack window, so the teardown-side reset cannot answer a
        // request left over from the group being torn down (the stray answer at 18:25:41) while
        // the next start still gets exactly one ack.
        IOLockLock(configurationLock);
        umiAckUntilUS = 0;
        IOLockUnlock(configurationLock);
        __atomic_store_n(&umiAckPendingValid, false, __ATOMIC_SEQ_CST);
        itlAwdlResetUmiAckLatch();
        itlLLWSetRealTimeGroupState(peerManager, false);
        // The 250 ms teardown answer (issue155i) is off by default. §18's path needs no extra
        // answer: the word is at 0 before the stop is forwarded, and a late post is exactly the
        // stray answer that was withdrawn on 12-08. -itlawdlstopack=1 arms it for A/B.
        if (stopAckEnabled && (data->addr[0] | data->addr[1] | data->addr[2] | data->addr[3] |
                               data->addr[4] | data->addr[5]))
        {
            IOLockLock(configurationLock);
            memcpy(umiStopAckPeer, data->addr, sizeof(umiStopAckPeer));
            umiStopAckAtUS = uptimeMicroseconds() + 250000ULL;
            IOLockUnlock(configurationLock);
            ITL_DIAG(setProperty("AWDLStopAckArmed", static_cast<uint32_t>(1), 32));
            if (stopAckTimer != nullptr)
            {
                ++stopAckTimerArms;
                stopAckTimer->setTimeoutUS(250000);
                ITL_DIAG(setProperty("AWDLStopAckTimerArms", stopAckTimerArms, 32));
            }
        }
    }
    const int result = kIOReturnSuccess;
    // Open the re-offer window so the cached UMI is sent again once the group is on the air.
    if (data->active) {
        awdlUmiResendUntilUS = uptimeMicroseconds() + 4000000ULL;
        ITL_DIAG(setProperty("AWDLUmiResendWindow", static_cast<uint32_t>(1), 32));
    } else {
        awdlUmiResendUntilUS = 0;
        ITL_DIAG(setProperty("AWDLUmiResendWindow", static_cast<uint32_t>(0), 32));
    }
    ITL_DIAG_ONLY(logRtgSideCarState("after", peerManager);)
    data->version = callerVersion;
    ITL_DIAG(setProperty("AWDL_RTGTrafficResult", static_cast<uint32_t>(result), 32));
#if ITL_DIAG_ENABLED
    if (callIndex < 2) {
        char key[40];
        snprintf(key, sizeof(key), "AWDL_RTG%uResult", callIndex);
        setProperty(key, static_cast<uint32_t>(result), 32);
    }
#endif
    if (result != kIOReturnSuccess) {
        // A failed Ensemble start leaves the peer marked RTG-active; subsequent
        // camera opens then skip traffic registration and keep the stale state.
        // Roll the registration back so the next open starts a clean UMI exchange.
        if (data->active != 0) {
            apple80211_awdl_peer_traffic_registration rollback = *data;
            rollback.version = 1;
            rollback.active = 0;
            const int rollbackResult =
                itlAWDLSetPeerTrafficRegistration(peerManager, &rollback);
            ITL_DIAG(setProperty("AWDL_RTGRollbackResult", static_cast<uint32_t>(rollbackResult), 32));
            if (rollbackResult != kIOReturnSuccess)
            {
                // The registration entry refuses this Clear, so drive the two states it owns
                // directly: the group's active flag and the peer's membership. Without this the
                // manager keeps believing the group is live and the next camera open skips its
                // registration, exactly the stuck state the camera path was showing.
                void *clearPeer = itlRtgFindPeer(peerManager, data->addr);
                ITL_DIAG(setProperty("AWDL_RTGClearPeer2", (unsigned long long)(uintptr_t)clearPeer, 64));
                if (clearPeer != nullptr)
                {
                    itlRtgRemovePeerFromGroup(peerManager, clearPeer, false);
                    ITL_DIAG(setProperty("AWDL_RTGRollbackRemove", 1, 32));
                }
                itlRtgSetActiveState(peerManager, false);
                ITL_DIAG(setProperty("AWDL_RTGRollbackActiveOff", 1, 32));
                itlLLWSetRealTimeGroupState(peerManager, false);
            }
        }
        return static_cast<IOReturn>(result);
    }
    ++rtgTrafficRegistrations;
    rtgTrafficRegistered = data->active != 0;
    ITL_DIAG(setProperty("AWDL_RTGTrafficRegistrations", rtgTrafficRegistrations, 32));
    ITL_DIAG(setProperty("AWDL_RTGTrafficRegistered", rtgTrafficRegistered));
    return kIOReturnSuccess;
}

IOReturn
AWDLInterface::setP2P_COEX_PROTECTION(apple80211_p2p_coex_protection *data)
{
    if (!nativeState.accept)
        return unsupported("setP2P_COEX_PROTECTION");
    // Same policy as the traffic registration: the layout is private to IO80211,
    // so acknowledge the request instead of failing it before the RTG path starts.
    if (data == nullptr)
        return kIOReturnBadArgument;
    ++p2pCoexProtectionRequests;
    ITL_DIAG(setProperty("AWDL_P2PCOEXProtectionRequests", p2pCoexProtectionRequests, 32));
    return kIOReturnSuccess;
}

IOReturn
AWDLInterface::setAWDL_RTG_PEER_STATS_CONFIG(apple80211_rtg_peer_stats_cfg *data)
{
    if (!nativeState.accept)
        return unsupported("setAWDL_RTG_PEER_STATS_CONFIG");
    // Opaque stats configuration; accepting it keeps Sidecar from marking AWDL degraded
    // when only the statistics side is missing (#42).
    if (data == nullptr)
        return kIOReturnBadArgument;
    ++rtgStatsConfigRequests;
    ITL_DIAG(setProperty("AWDL_RTGStatsConfigRequests", rtgStatsConfigRequests, 32));
    return kIOReturnSuccess;
}


// -awdlpeercache: IO80211 asks the driver to keep an AWDL peer in its "firmware
// peer cache" via APPLE80211_IOC_PEER_CACHE_CONTROL (IO80211P2PDataPathManager::
// sendIoctlToCachePeer, decoded from 26.7.2). For an add, IO80211 counts success itself
// (_currentPeerCacheSize, "CPC"/"Cached peer count" in its log); answering "unsupported"
// left the count at 0 and kept the AWDL schedule in No-Cached-Peers states. The request
// is a 464-byte IO80211-allocated buffer: version at +0, opcode at +4 (0 add, 2 delete;
// 1 and 3 are firmware indications in the other direction), peer address at +8. Intel
// firmware has no such cache, so the driver acknowledges and, like the chip, emits the
// corresponding indication (AWDLPeerCache.hpp, from runPeerCache); IO80211 decrements
// only on the delete indication. An earlier note claimed IO80211 could not be reached
// on awdl0; 26.7.2's AWDL peer manager does pass event 0x33 while AWDL is enabled.
IOReturn AWDLInterface::setPEER_CACHE_CONTROL(apple80211_peer_cache_control *data)
{
    if (!nativeState.accept || !peerCacheAccept)
    {
        peerCacheRefused++;
        return unsupported("setPEER_CACHE_CONTROL");
    }
    if (!data)
        return kIOReturnBadArgument;
    const uint8_t *raw = reinterpret_cast<const uint8_t *>(data);
    uint32_t version, opcode;
    memcpy(&version, raw, sizeof(version));
    memcpy(&opcode, raw + 4, sizeof(opcode));
    IOReturn result = kIOReturnSuccess;
    switch (opcode)
    {
        case AWDL::PeerCacheRequests::kOpAdd:
        case AWDL::PeerCacheRequests::kOpUpdate:
        case AWDL::PeerCacheRequests::kOpDelete:
            // The chip's indication is posted later. Without room for it the request is refused,
            // so IO80211 will not count an add that could never be confirmed (it is counted as
            // lost).
            if (!peerCache.requested(opcode, version, raw + 8))
            {
                peerCacheRefused++;
                result = kIOReturnNoResources;
            }
            else if (opcode == AWDL::PeerCacheRequests::kOpAdd)
            {
                peerCacheAdds++;
            }
            else if (opcode == AWDL::PeerCacheRequests::kOpUpdate)
            {
                peerCacheUpdates++;
            }
            else
            {
                peerCacheDeletes++;
            }
            break;
        default:
            peerCacheOther++;
            result = kIOReturnUnsupported;
            break;
    }
    peerCacheLastOp = opcode;
    peerCacheLastVersion = version;
    peerCacheLastPeer[0] = raw[12];
    peerCacheLastPeer[1] = raw[13];
    // IO80211 issues this from IO80211P2PDataPathManager::addPeerToFWCache and, without leaving its
    // own call chain, rereads IO80211Peer::cachedInFw ([peer+0x18] +0x259 bit0) before
    // sendRealTimeUMI will put the Ensemble UMI on the air; a clear bit is what logs
    // "WARN: Not safe to send UMI" and leaves the 3 s wait empty. A peer that arrives with no
    // earlier traffic (Sidecar's Mac is one; the camera's iPhone is already cached by its own
    // packets) has both cache bits clear, so the answer has to land inside this call instead of on
    // the next work-loop pass. -itlawdlpeercachesync=0 restores the work-loop-only posting.
    static int inlinePost = -1;
    if (inlinePost < 0)
    {
        int value = 1;
        PE_parse_boot_argn("itlawdlpeercachesync", &value, sizeof(value));
        inlinePost = value;
    }
    if (result == kIOReturnSuccess && inlinePost)
        (void)flushPeerCacheIndications(true);
    publishPeerCache();
    return result;
}

// AWDL_PeerCache: IO80211 requests, driver asks and posted indications. Only the last two
// address bytes are visible.
void AWDLInterface::publishPeerCache()
{
    char text[256];
    snprintf(text, sizeof(text),
             "adds %u updates %u deletes %u other %u refused %u; last op %u ver %u peer ..:%02x:%02x; "
             "asked %u already cached %u, indications posted %u (inline %u workloop %u) lost %u, "
             "activity rx %u tx %u%s",
             peerCacheAdds, peerCacheUpdates, peerCacheDeletes, peerCacheOther, peerCacheRefused,
             peerCacheLastOp,
             peerCacheLastVersion, peerCacheLastPeer[0], peerCacheLastPeer[1], peerCache.asks,
             peerCache.alreadyCached, peerCache.posted, peerCacheInline, peerCachePass,
             peerCache.dropped, peerCache.rxGiven,
             peerCache.txGiven, peerCacheAsk ? "" : " (not asking: -awdlnopeercachereq)");
    ITL_DIAG(setProperty("AWDL_PeerCache", text));
}

// AWDLPeerCache.hpp. Indications come first, so an earlier add is completed before the next ask.
// APPLE80211_M_PEER_CACHE_CONTROL is message 51 (0x33) and unnamed in our headers.
extern unsigned peerDataTimes(AWDL::DataPeer *out, unsigned max, uint64_t withinUS, uint64_t *nowUS);
// IO80211Peer's two per-peer times, the ones its own data path sets on every packet and its uncaching rule reads.
// Our AWDL RX and injected TX never pass through that path, so without these a peer with live data still looked
// quiet and IO80211 dropped it from its cache about every 4 s mid-transfer. Exported from every checked build
// (14.8.3 through 26.7.3); reached only when the peer manager is IO80211AWDLPeerManager's own type.
extern "C" void *itlPeerManagerFindPeer(void *peerManager, const uint8_t *address)
    __asm__("__ZN18IO80211PeerManager8findPeerEPh");
extern "C" void itlPeerSetLastRxUnicast(void *peer, unsigned long long when)
    __asm__("__ZN11IO80211Peer28setLastRxUnicastLinkActivityEy");
extern "C" void itlPeerSetLastQueuePacket(void *peer, unsigned long long when)
    __asm__("__ZN11IO80211Peer18setLastQueuePacketEy");
// Posts every queued cache indication. control() only fills a stack buffer and
// reportDataPathEvents copies it before returning, so the nested call from setPEER_CACHE_CONTROL
// adds no state of its own: it just moves the answer into the call IO80211 already made.
bool AWDLInterface::flushPeerCacheIndications(bool fromRequest)
{
    if (!nativeState.accept || !peerCacheAccept)
        return false;
    constexpr unsigned kPeerCacheControlEvent = 51;
    AWDL::PeerCacheRequests::Indication in;
    bool any = false;
    while (peerCache.next(&in))
    {
        uint8_t control[AWDL::PeerCacheRequests::kControlBytes];
        AWDL::PeerCacheRequests::control(in, control);
        reportDataPathEvents(kPeerCacheControlEvent, control, sizeof(control), false);
        any = true;
        if (fromRequest)
            ++peerCacheInline;
        else
            ++peerCachePass;
    }
    return any;
}

void AWDLInterface::runPeerCache()
{
    if (!nativeState.accept || !peerCacheAccept)
        return;
    bool changed = flushPeerCacheIndications(false);
    {
        AWDL::DataPeer peers[AWDL::PeerCacheRequests::kPeers];
        uint8_t due[AWDL::PeerCacheRequests::kPeers][6];
        uint64_t nowUS = 0;
        const unsigned n =
            peerDataTimes(peers, AWDL::PeerCacheRequests::kPeers, 2000000, &nowUS);
        // -awdlnopeercachereq stops only our own requests (none due): the peers stay tracked and their activity
        // times still reach IO80211 below, which is what keeps macOS from uncaching them.
        const unsigned d = peerCache.due(peers, n, nowUS, due,
                                         peerCacheAsk ? AWDL::PeerCacheRequests::kPeers : 0);
        for (unsigned i = 0; i < d; ++i)
        {
            // IO80211VirtualInterface::cachePeer wraps addPeerToFWCache with IO80211's checks; its
            // second argument returns 1 when the peer was already cached.
            unsigned int already = 0;
            cachePeer(reinterpret_cast<ether_addr *>(due[i]), &already);
            peerCache.answered(due[i], already);
            changed = true;
        }
        // D1: hand IO80211 each peer's last unicast receive and send times. Only through the peer manager when it is
        // IO80211AWDLPeerManager's own type, and only on a build whose layout was checked (or -awdlanybuild), the
        // same gate the data counters use: a moved object on an unchecked build disables this rather than writing
        // into something else.
        void *pm = n && (buildVerified() || buildForced())
            ? itlSkywalkGetPeerManager(static_cast<IO80211SkywalkInterface *>(this))
            : nullptr;
        if (pm && (reinterpret_cast<uintptr_t>(pm) < 0xffffff8000000000ULL ||
                   *reinterpret_cast<const uintptr_t *>(pm) !=
                       reinterpret_cast<uintptr_t>(skyNativeAWDLPeerManagerVtable + 2)))
            pm = nullptr;
        for (unsigned i = 0; pm && i < n; ++i)
        {
            // Looked up first: a time counts as given only once IO80211 has a peer object to hold it.
            void *peer = itlPeerManagerFindPeer(pm, peers[i].addr);
            if (!peer)
                continue;
            uint64_t rxUS = 0, txUS = 0;
            if (!peerCache.activity(peers[i], &rxUS, &txUS))
                continue;
            // Driver uptime is clock_get_uptime's, mach_absolute_time in nanoseconds: convert back the same way.
            uint64_t abs = 0;
            if (rxUS)
            {
                nanoseconds_to_absolutetime(rxUS * 1000, &abs);
                itlPeerSetLastRxUnicast(peer, abs);
            }
            if (txUS)
            {
                nanoseconds_to_absolutetime(txUS * 1000, &abs);
                itlPeerSetLastQueuePacket(peer, abs);
            }
            changed = true;
        }
    }
    if (changed)
        publishPeerCache();
}

extern bool buildVerified();
extern bool buildForced();

void AWDLInterface::acceptNativeRequests()
{
    nativeState.accept = true;
    ITL_DIAG(setProperty("AWDLNativeUp", true));
    debugFlagsWanted = kItlCleanBuild ? false : itlResFlag("-awdlpmdebug", 0x2);
    peerCacheAccept = itlResFlag("-awdlpeercache", 0x1);
    {
        int none = 0;
        peerCacheAsk =
            peerCacheAccept && !PE_parse_boot_argn("-awdlnopeercachereq", &none, sizeof(none));
    }
    ITL_DIAG(setProperty("AWDL_PeerCache", peerCacheAccept ? "on, no requests yet" : "off"));
    // The request holds a raw pointer at a fixed offset, a layout verified only for the supported
    // builds. On other builds copying stays off unless -awdlanybuild is set
    // (buildForced): an unverified build then behaves like a verified one (other devices
    // list the Mac only with it), with the pointer range-checked and the copy validated
    // (storeMasterIndication), though the layout is unconfirmed.
    const bool wanted = featureEnabled("-awdlmitx");
    const bool verified = buildVerified();
    const bool forced = !verified && buildForced();
    masterIndicationEnabled = wanted && (verified || forced);
    const char *miState;
    if (!wanted)
        miState = "off";
    else if (!masterIndicationEnabled)
        miState = "blocked: build not verified";
    else if (forced)
        miState = "on (unverified build, -awdlanybuild)";
    else
        miState = "on";
    ITL_DIAG(setProperty("AWDLMiState", miState));
}

#if __IO80211_TARGET != __MAC_14_4 // not a virtual on Sonoma
// wifip2pd assigns a fresh random address to awdl0 (it logged "Can't assign requested address"
// while this was refused, #85). That address becomes ours: announcements, data frames and receive
// filtering all use localFrameAddress, and the firmware listener follows the address in macOS-built
// sync frames, changing its own before transmitting. Only the count is published. Taken from
// ann0see's diff in #85.
IOReturn AWDLInterface::setMacAddress(ether_addr &address)
{
    IOLock *lock = ensureConfigurationLock();
    if (!lock)
        return kIOReturnNoMemory;
    IOLockLock(lock);
    memcpy(localFrameAddress, &address, sizeof(localFrameAddress));
    IOLockUnlock(lock);
    // The companion is created once, but wifip2pd can move awdl0 to a new
    // random address later. Keep llw0's ifnet address equal to the parent's;
    // IO80211 binds the low-latency Skywalk link by that address.
    if (companionInterface != nullptr)
        companionInterface->setLinkAddress(address.octet);
    ITL_DIAG(setProperty("AWDLAddressSetCalls", ++addressSetCalls, 32));
    return kIOReturnSuccess;
}
#endif

IOReturn AWDLInterface::getAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *data)
{
    if (!nativeState.accept)
        return unsupported("getAWDL_AF_TX_MODE");
    if (!data)
        return kIOReturnBadArgument;
    // The local struct's 64-bit mode does not match the native record, which stores
    // a 32-bit mode after the version. Only those two fields are touched.
    data->version = APPLE80211_VERSION;
    memcpy(reinterpret_cast<uint8_t *>(data) + 4, &afTxModeValue, sizeof(afTxModeValue));
    return kIOReturnSuccess;
}

IOReturn AWDLInterface::setAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *data)
{
    if (!nativeState.accept)
        return unsupported("setAWDL_AF_TX_MODE");
    if (!data)
        return kIOReturnBadArgument;
    memcpy(&afTxModeValue, reinterpret_cast<const uint8_t *>(data) + 4, sizeof(afTxModeValue));
    ITL_DIAG(setProperty("AWDLAfTxMode", afTxModeValue, 32));
    return kIOReturnSuccess;
}

// Success is reported without sending anything: the request format is unknown, so
// this build only records it. The sample covers just the fixed header before 0x28: on Tahoe and
// Sequoia the length is at 0x28 and a raw kernel pointer at 0x30, and neither may be published.
IOReturn AWDLInterface::noteOobRequest(const apple80211_awdl_oob_request *data, const char *name)
{
    if (!nativeState.accept)
        return unsupported(name);
    if (!data)
        return kIOReturnBadArgument;
    ++oobRequests;
    if (oobRequests == 1 || !(oobRequests % 16))
        ITL_DIAG(setProperty("AWDLOobRequests", oobRequests, 32));
    if (!oobSampled && awdlRawSamples)
    {
        oobSampled = true;
        uint16_t length;
        memcpy(&length, reinterpret_cast<const uint8_t *>(data) + 0x28, sizeof(length));
        if (auto *sample = OSData::withBytes(data, 0x28))
        {
            ITL_DIAG(setProperty("AWDLOobSample", sample));
            sample->release();
        }
        ITL_DIAG(setProperty("AWDLOobFirstName", name));
        ITL_DIAG(setProperty("AWDLOobFirstLength", length, 32));
    }
    return kIOReturnSuccess;
}

IOReturn AWDLInterface::setAWDL_OOB_REQUEST(apple80211_awdl_oob_request *data)
{
    const IOReturn result = noteOobRequest(data, "setAWDL_OOB_REQUEST");
    if (result == kIOReturnSuccess && umiEnabled())
        storeUnicastMI(data);
    return result;
}

// IO80211AWDLPeerManager::sendUnicastMI (26.7.2) fills the request: +0x04 peer address (6 bytes),
// +0x14 options (u16: 6, or 0xe for a peer "UMIOnDwell"), +0x16 u32 and +0x1a u16 from the peer
// manager, +0x28 body length (u16), +0x30 pointer to the body, built by
// buildMasterIndicationTemplate(unicast) into the peer manager's own buffer (max 0x4b0): the same
// TLV layout as the AUTO request's MI template. The copy is validated like the MI template and sent
// once by the sync builder to that peer.
void AWDLInterface::storeUnicastMI(const apple80211_awdl_oob_request *data)
{
    const auto *raw = reinterpret_cast<const uint8_t *>(data);
    uint16_t length, options;
    const uint8_t *source;
    uint8_t peer[6];
    memcpy(peer, raw + 0x04, sizeof(peer));
    memcpy(&options, raw + 0x14, sizeof(options));
    memcpy(&length, raw + 0x28, sizeof(length));
    memcpy(&source, raw + 0x30, sizeof(source));
    ++umiRequests;
    const bool groupPeer = peer[0] & 1;
    auto reject = [&]() {
        ++umiRejected;
        ITL_DIAG(setProperty("AWDLUmiRejected", umiRejected, 32));
    };
    if (reinterpret_cast<uintptr_t>(source) < 0xffffff8000000000ULL)
    {
        reject();
        return;
    }
    if (length == 0 || length > sizeof(umiBody) || groupPeer)
    {
        reject();
        return;
    }
    if (!ensureConfigurationLock())
    {
        reject();
        return;
    }
    auto *local = static_cast<uint8_t *>(IOMalloc(length));
    if (!local)
        return;
    memcpy(local, source, length);
    if (!AWDL::masterIndicationWellFormed(local, length))
    {
        IOFree(local, length);
        reject();
        return;
    }
    // The peer manager builds TLV 18 from its cached cluster identity, which on this machine is
    // the election master (an Apple TV), not this interface. TLV 18 carries root then sender:
    // rewrite the sender's copy so the frame is self-consistent with its own addr2.
    // The peer manager stamps the cluster master's address into the payload wherever a peer would
    // write its own: TLV 5 carries the AF initiator, TLV 18 carries root then sender. Every
    // reference frame a working Apple peer emits lists its own address in those slots, so align
    // ours with the interface address instead of the elected master.
    uint32_t patched = 0;
    for (size_t off = 0; off + 15 <= (size_t)length; ++off)
    {
        if (local[off] == 0x18 && local[off + 1] == 0x28 && local[off + 2] == 0)
        {
            memcpy(local + off + 3, localFrameAddress, sizeof(localFrameAddress));
            memcpy(local + off + 9, localFrameAddress, sizeof(localFrameAddress));
            ITL_DIAG(setProperty("AWDLUmiPatchOff", (uint32_t)off, 32));
            ++patched;
            break;
        }
    }
    for (size_t off = 0; off + 14 <= (size_t)length; ++off)
    {
        if (local[off] == 0x05 && local[off + 1] == 0x15 && local[off + 2] == 0 && local[off + 7] == 0)
        {
            memcpy(local + off + 8, localFrameAddress, sizeof(localFrameAddress));
            ITL_DIAG(setProperty("AWDLUmiPatch5Off", (uint32_t)off, 32));
            ++patched;
            break;
        }
    }
    for (size_t off = 0; off + 32 <= (size_t)length; ++off)
    {
        if (local[off] != 0x0c || local[off + 1] != 0x2f || local[off + 2] != 0)
            continue;
        // TLV 0x0c mirrors a peer's own master indication: its address sits at content +17.
        memcpy(local + off + 3 + 17, localFrameAddress, sizeof(localFrameAddress));
        ITL_DIAG(setProperty("AWDLUmiPatchCOff", (uint32_t)off, 32));
        ++patched;
        break;
    }
    // TLV 0x1f (real-time group membership) is left exactly as the frame builder
    // produced it. The research patch that stamped the flag byte, the peer
    // address, the group id and the slot index into it is not part of the
    // product build: it rewrote a frame the peer manager owns, and no product
    // path depends on that rewrite.
    if (patched)
    {
        ITL_DIAG(setProperty("AWDLUmiSelfPatched", patched, 32));
        char selfText[24];
        snprintf(selfText, sizeof(selfText), "%02x:%02x:%02x:%02x:%02x:%02x",
                 localFrameAddress[0], localFrameAddress[1], localFrameAddress[2],
                 localFrameAddress[3], localFrameAddress[4], localFrameAddress[5]);
        ITL_DIAG(setProperty("AWDLUmiLocal", selfText, 24));
    }
    // Read-only: the real-time-group TLV exactly as the peer manager built it. TLV 0x1f is
    // assembled from the peer's cached group state, so the question is whether that cache is
    // populated at the moment macOS hands the body over. Nothing here rewrites the frame.
    ITL_DIAG(setProperty("AWDLUmiOpt16", (uint32_t)options, 32));
    for (size_t tlvOff = 0; tlvOff + 20 <= length; ++tlvOff)
    {
        if (local[tlvOff] != 0x1f || local[tlvOff + 1] != 0x11 || local[tlvOff + 2] != 0)
            continue;
        char tlvHex[3 * 17 + 1];
        for (size_t i = 0; i < 17; ++i)
            snprintf(tlvHex + 3 * i, 4, "%02x ", local[tlvOff + 3 + i]);
        tlvHex[3 * 17] = '\0';
        ITL_DIAG(setProperty("AWDLUmi1f", tlvHex));
        ITL_DIAG(setProperty("AWDLUmi1fOff", (uint32_t)tlvOff, 32));
        break;
    }
    if (options & 8)
        ++umiOnDwell;
    IOLockLock(configurationLock);
    if (umiLength)
        ++umiReplaced;
    memcpy(umiBody, local, length);
    umiLength = length;
    // Keep a copy: macOS asks once, but a far end only joins after seeing the offer repeatedly, so
    // the sync builder re-sends this body while the registration stays unconfirmed.
    memcpy(umiCacheBody, local, length);
    umiCacheLength = length;
    umiCacheAtUS = uptimeMicroseconds();
    memcpy(umiPeer, peer, sizeof(umiPeer));
    umiAtUS = uptimeMicroseconds();
    awdlUmiAtUS = umiAtUS;
    IOLockUnlock(configurationLock);
    IOFree(local, length);
    __atomic_store_n(&awdlUmiPending, 1U, __ATOMIC_SEQ_CST);
    // Read-only evidence: the exact body macOS handed us, so the TLV we transmit can be compared
    // byte for byte against the peer-side view. Capped at 200 bytes to keep the property small.
    {
        const size_t shown = length < 200 ? length : 200;
        char hex[3 * 200 + 1];
        for (size_t i = 0; i < shown; ++i)
            snprintf(hex + 3 * i, 4, "%02x ", umiBody[i]);
        hex[3 * shown] = '\0';
        char peerText[32];
        snprintf(peerText, sizeof(peerText), "%02x:%02x:%02x:%02x:%02x:%02x",
                 peer[0], peer[1], peer[2], peer[3], peer[4], peer[5]);
        ITL_DIAG(setProperty("AWDLUmiPeer", peerText));
        ITL_DIAG(setProperty("AWDLUmiLen", (uint32_t)length, 32));
        ITL_DIAG(setProperty("AWDLUmiHead", hex));
    }
}

bool AWDLInterface::reofferUnicastMI(uint64_t nowUS)
{
    static uint64_t lastOfferUS;
    if (!configurationLock)
        return false;
    // Inside the post-registration window the offer is re-sent even while the peer keeps confirming,
    // because the first body was built before the group existed. Outside it the old rule stands.
    const bool forced = awdlUmiResendUntilUS && nowUS < awdlUmiResendUntilUS;
    // The far end only joins after it has seen the offer more than once; macOS asks exactly once,
    // and the single pass is dropped if the peer misses that availability window.
    if (!forced && awdlRtgLastConfirmUS && nowUS > awdlRtgLastConfirmUS &&
        nowUS - awdlRtgLastConfirmUS < 800000ULL)
        return false;
    IOLockLock(configurationLock);
    const size_t length = umiCacheLength;
    if (length == 0 || nowUS <= umiCacheAtUS ||
        (!forced && nowUS - umiCacheAtUS > 3000000ULL) ||
        (lastOfferUS && nowUS - lastOfferUS < (forced ? 150000ULL : 120000ULL)))
    {
        IOLockUnlock(configurationLock);
        return false;
    }
    memcpy(umiBody, umiCacheBody, length);
    umiLength = length;
    umiAtUS = nowUS;
    lastOfferUS = nowUS;
    IOLockUnlock(configurationLock);
    __atomic_store_n(&awdlUmiPending, 1U, __ATOMIC_SEQ_CST);
    ITL_DIAG(setProperty("AWDLUmiReoffers", ++awdlUmiReoffers, 32));
    return true;
}

bool AWDLInterface::takeUnicastMI(uint8_t *output, size_t capacity, size_t *written,
                                     uint8_t peer[6], uint64_t nowUS, const uint8_t *execSlots)
{
    if (!configurationLock || !output || !written || !peer)
        return false;
    auto *mi = static_cast<uint8_t *>(IOMalloc(sizeof(umiBody)));
    if (!mi)
        return false;
    IOLockLock(configurationLock);
    const size_t length = umiLength;
    const uint64_t atUS = umiAtUS;
    if (length)
    {
        memcpy(mi, umiBody, length);
        memcpy(peer, umiPeer, 6);
    }
    umiLength = 0;
    IOLockUnlock(configurationLock);
    __atomic_store_n(&awdlUmiPending, 0U, __ATOMIC_SEQ_CST);
    bool built = false;
    // macOS asks within its AW about the peer it awaits; the radio holds one at most 1.1 s for the
    // peer's AW, so one older than 2.2 s (with no frame sent meanwhile) is stale.
    if (length && nowUS > atUS && nowUS - atUS > 2200000ULL)
        ++umiStale;
    else if (length)
    {
        built = buildMITLVs(mi, length, output, capacity, written, execSlots);
        if (!built)
            ++umiBuildFailed;
    }
    IOFree(mi, sizeof(umiBody));
    publishUnicastMI();
    // Read-only evidence: whether the stored body survived the TLV build and what the first bytes
    // of the frame we are about to hand to the radio look like.
    ITL_DIAG(setProperty("AWDLUmiTakeLen", (uint32_t)length, 32));
    ITL_DIAG(setProperty("AWDLUmiBuilt", built ? 1 : 0, 32));
    {
        const size_t shown = built && *written > 32 ? 32 : (built ? *written : 0);
        char hex[3 * 32 + 1];
        for (size_t i = 0; i < shown; ++i)
            snprintf(hex + 3 * i, 4, "%02x ", output[i]);
        hex[3 * shown] = '\0';
        ITL_DIAG(setProperty("AWDLUmiFrameHead", hex));
    }
    return built;
}

void AWDLInterface::noteUnicastMISent()
{
    ++umiSent;
    // The peer answers within its own availability window, so remember who this one went to;
    // the first frame that arrives from that peer is its answer. -itlawdlafackoff turns the
    // report off, since it is the one change here that talks to io80211 about a live session.
    static int ackEnabled = -1;
    if (ackEnabled < 0)
    {
        char none[8];
        ackEnabled = PE_parse_boot_argn("-itlawdlafackoff", none, sizeof(none)) ? 0 : 1;
    }
    if (ackEnabled && configurationLock && !awdlUmiAckLatchDone)
    {
        IOLockLock(configurationLock);
        memcpy(umiAckPeer, umiPeer, sizeof(umiAckPeer));
        // 700 ms, as in the 18:12 build that did form the group (RTG size 1, peer TLV flags 0x40).
        // The peer answers inside its own availability window, i.e. well under half a second.
        umiAckUntilUS = uptimeMicroseconds() + 700000ULL;
        IOLockUnlock(configurationLock);
    }
    publishUnicastMI();
}

void AWDLInterface::noteUnicastMIAck(const uint8_t mac[6])
{
    if (!mac)
        return;
    static int ackEnabled = -1;
    if (ackEnabled < 0)
    {
        char none[8];
        ackEnabled = PE_parse_boot_argn("-itlawdlafackoff", none, sizeof(none)) ? 0 : 1;
    }
    if (!ackEnabled || !configurationLock)
        return;
    bool armed;
    {
        IOLockLock(configurationLock);
        const uint64_t nowUS = uptimeMicroseconds();
        armed = umiAckUntilUS && nowUS <= umiAckUntilUS && AWDL::sameAddress(mac, umiAckPeer);
        // One answer per send: a second frame from the same peer is a sync frame, not another ack.
        if (armed)
            umiAckUntilUS = 0;
        IOLockUnlock(configurationLock);
    }
    if (!armed)
        return;
    // This runs in the receive interrupt: io80211's peer manager dispatches work onto a kernel
    // thread and panics when it is reached from here (IO80211Glue.cpp:419, "trying to send on
    // thread", 2026-12-08 17:58). Only record the answer; the AW-slot builder reports it from
    // the work loop, the same context that already posts the peer-cache event.
    IOLockLock(configurationLock);
    memcpy(umiAckPending, mac, sizeof(umiAckPending));
    IOLockUnlock(configurationLock);
    __atomic_store_n(&umiAckPendingValid, true, __ATOMIC_SEQ_CST);
}

void AWDLInterface::postPendingUnicastMIAck()
{
    if (!__atomic_exchange_n(&umiAckPendingValid, false, __ATOMIC_SEQ_CST))
        return;
    // Latch before reporting: from here on this registration may not produce another answer, so
    // no keep-alive send can re-arm the window.
    awdlUmiAckLatchDone = true;
    uint8_t mac[6] = {};
    {
        IOLockLock(configurationLock);
        memcpy(mac, umiAckPending, sizeof(mac));
        IOLockUnlock(configurationLock);
    }
    // The peer manager reads the peer's MAC first and then this byte: zero means the peer
    // acknowledged the unicast MI, anything else makes it drop the group as a failed start.
    constexpr unsigned kUnicastAfStatusEvent = 69;
    uint8_t status[7] = {};
    memcpy(status, mac, sizeof(status) - 1);
    reportDataPathEvents(kUnicastAfStatusEvent, status, sizeof(status), false);
    {
        IOLockLock(configurationLock);
        const unsigned posted = ++umiAckPosts;
        IOLockUnlock(configurationLock);
        ITL_DIAG(setProperty("AWDLAfAckPosts", posted, 32));
        ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("AWDLUmiAckLatched",
                                                        static_cast<uint32_t>(1), 32));
    }
    // 2026-12-08 later: clearing the ensemble state word here was wrong — the group did form
    // ("Done with traffic registration") and then native tore it down 2 s later ("Request to
    // remove all RTG Peers"), because its own Done bookkeeping expects the word to stay at 2 for
    // the life of the group. The clear now happens only when a teardown registration arrives
    // (see itlClearEnsembleStateOnTeardown), so a live session never sees it move.
    publishUnicastMI();
}

// Fallback only, and off by default: reporting our own UMI back as the answer does not move
// [peerManager+0x102ac] to 2 by itself, so it cannot turn a failed registration into a real one —
// it only hides whether the peer actually answered. The real source is the peer's first data-path
// frame (see ItlLLWInterface::wants). Enable with -itlawdlumisynthon to force a report once most
// of the 700 ms window is gone with no answer.
// Native teardown: sendRealTimeUMI -> setEnsembleUMIStatus(WAIT) -> waitForPeerManagerEvent(9, 3000 ms).
// The event is signalled by processUnicastAfStatus (status 2, 0xffffff80021ec227), which a stop never
// triggers on its own. One report per teardown, posted after the wait is running.
void AWDLInterface::onStopAckTimer()
{
    ++stopAckTimerFires;
    ITL_DIAG(setProperty("AWDLStopAckTimerFires", stopAckTimerFires, 32));
    maybePostStopUmiAck();
}

// Steering keep-alive (issue155j). addPeerToRealTimeGroup arms a one-shot hysteresis latch at
// [peerManager+0x103b8] and writes the steering clock [pm+0x10298]; monitorAWDLState refreshes the
// clock and re-enables steering once, then clears the latch (0x21f2c0f). Nothing re-arms it unless
// the peer is added again, so five seconds later monitorAWDLStats sees now-[0x10298] >= 5001 ms
// every second and calls enableSteering(false) + "Disable Steering on Timeout" (0x21d2b8c). Apple's
// flow re-arms it indirectly, because each peer AF status runs addPeerToRealTimeGroup again; we
// cannot re-enter that path from inside the registration notify (documented above), so this source
// re-arms the latch once a second instead — native's own monitor then does the refresh and the
// enable, and the field is never held by us. -itlawdlsteerkip=0 turns it off.
// The published clock age is the check that matters: it must stay near 1000 ms. If it keeps
// growing while the latch reads 1, the state monitor skipped the refresh (its [pm+0xfe98] gate),
// and the timeout would only be muted, not fixed.
void AWDLInterface::onSteerTimer()
{
    if (steerTimer == nullptr)
        return;
    const uint64_t nowUS = uptimeMicroseconds();
    if (!itlAwdlRtgActive(nowUS) || !steerKeepAliveEnabled)
    {
        ++steerLatchIdle;
        ITL_DIAG(setProperty("AWDLSteerLatchIdle", steerLatchIdle, 32));
        steerTimer->setTimeoutUS(1000000);
        return;
    }
    void *peerManager = itlSkywalkGetPeerManager(static_cast<IO80211SkywalkInterface *>(this));
    if (peerManager != nullptr)
    {
        uint8_t *base =
            *reinterpret_cast<uint8_t **>(reinterpret_cast<uint8_t *>(peerManager) + 0x20);
        if (base != nullptr)
        {
            volatile uint8_t *latch = reinterpret_cast<volatile uint8_t *>(base + 0x103b8);
            const uint8_t latchBefore = *latch;
            if ((latchBefore & 1u) == 0)
            {
                *latch = static_cast<uint8_t>(latchBefore | 1u);
                ++steerLatchArms;
            }
            const uint64_t clockAt = *reinterpret_cast<volatile uint64_t *>(base + 0x10298);
            const uint64_t ageMS = (clockAt != 0 && nowUS > clockAt) ? (nowUS - clockAt) / 1000ULL : 0;
            ITL_DIAG(setProperty("AWDLSteerLatchArms", steerLatchArms, 32));
            ITL_DIAG(setProperty("AWDLSteerLatchNow", static_cast<uint32_t>(*latch & 1u), 32));
            ITL_DIAG(setProperty("AWDLSteerClockAgeMs",
                                 static_cast<uint32_t>(ageMS > 0xffffffffULL ? 0xffffffffULL : ageMS), 32));
        }
    }
    steerTimer->setTimeoutUS(1000000);
}

static void itlAwdlSteerFire(OSObject *owner, IOTimerEventSource *sender)
{
    auto *iface = OSDynamicCast(AWDLInterface, owner);
    if (iface == nullptr)
        return;
    iface->onSteerTimer();
}

static void itlAwdlStopAckFire(OSObject *owner, IOTimerEventSource *sender)
{
    auto *iface = OSDynamicCast(AWDLInterface, owner);
    if (iface == nullptr)
        return;
    iface->onStopAckTimer();
}

void AWDLInterface::maybePostStopUmiAck()
{
    if (!configurationLock)
        return;
    uint64_t atUS = 0;
    uint8_t peer[6] = {};
    {
        IOLockLock(configurationLock);
        atUS = umiStopAckAtUS;
        memcpy(peer, umiStopAckPeer, sizeof(peer));
        IOLockUnlock(configurationLock);
    }
    if (!atUS)
        return;
    const uint64_t nowUS = uptimeMicroseconds();
    if (nowUS < atUS)
        return;
    {
        IOLockLock(configurationLock);
        umiStopAckAtUS = 0;
        IOLockUnlock(configurationLock);
    }
    // A window older than 2 s belongs to a teardown that already gave up; do not answer a dead wait.
    if (nowUS > atUS + 2000000ULL)
    {
        ITL_DIAG(setProperty("AWDLStopAckStale", static_cast<uint32_t>(1), 32));
        return;
    }
    constexpr unsigned kUnicastAfStatusEvent = 69;
    uint8_t status[7] = {};
    memcpy(status, peer, sizeof(status) - 1);
    reportDataPathEvents(kUnicastAfStatusEvent, status, sizeof(status), false);
    {
        IOLockLock(configurationLock);
        ++umiStopAckPosts;
        IOLockUnlock(configurationLock);
        ITL_DIAG(setProperty("AWDLAfStopAckPosts", umiStopAckPosts, 32));
    }
}

void AWDLInterface::maybePostSyntheticUmiAck()
{
    static int synthEnabled = -1;
    if (synthEnabled < 0)
    {
        char none[8];
        synthEnabled = PE_parse_boot_argn("-itlawdlumisynthon", none, sizeof(none)) ? 1 : 0;
    }
    if (!synthEnabled || !configurationLock || awdlUmiAckLatchDone)
        return;
    if (__atomic_load_n(&umiAckPendingValid, __ATOMIC_SEQ_CST))
        return;
    uint64_t untilUS = 0;
    uint8_t peer[6] = {};
    {
        IOLockLock(configurationLock);
        untilUS = umiAckUntilUS;
        memcpy(peer, umiAckPeer, sizeof(peer));
        IOLockUnlock(configurationLock);
    }
    if (!untilUS)
        return;
    const uint64_t nowUS = uptimeMicroseconds();
    // A tick can land anywhere around the 700 ms window: answer once at most 300 ms of it is left,
    // and treat a window that ended more than 3 s ago as a leftover from an earlier attempt.
    if (nowUS + 300000ULL < untilUS)
        return;
    if (nowUS > untilUS + 3000000ULL)
    {
        IOLockLock(configurationLock);
        umiAckUntilUS = 0;
        IOLockUnlock(configurationLock);
        return;
    }
    IOLockLock(configurationLock);
    umiAckUntilUS = 0;
    memcpy(umiAckPending, peer, sizeof(umiAckPending));
    ++umiAckSynth;
    IOLockUnlock(configurationLock);
    __atomic_store_n(&umiAckPendingValid, true, __ATOMIC_SEQ_CST);
}

void AWDLInterface::publishUnicastMI()
{
    char text[160];
    snprintf(text, sizeof(text),
             "requests %u rejected %u replaced %u sent %u acked %u (synth %u) stale %u build-failed %u on-dwell %u",
             umiRequests, umiRejected, umiReplaced, umiSent, umiAckPosts, umiAckSynth, umiStale,
             umiBuildFailed, umiOnDwell);
    ITL_DIAG(setProperty("AWDLUmi", text));
}

IOReturn AWDLInterface::setAWDL_OOB_AUTO_REQUEST(apple80211_awdl_oob_request *data)
{
    const IOReturn result = noteOobRequest(data, "setAWDL_OOB_AUTO_REQUEST");
    if (result == kIOReturnSuccess && masterIndicationEnabled)
    {
        // The slots and offset macOS requests are read from the request itself (layout as for the
        // MI pointer).
        const auto *raw = reinterpret_cast<const uint8_t *>(data);
        uint32_t offset, bitmap;
        uint16_t options;
        memcpy(&offset, raw + 0x0c, sizeof(offset));
        memcpy(&bitmap, raw + 0x10, sizeof(bitmap));
        memcpy(&options, raw + 0x14, sizeof(options));
        if (bitmap != awdlMiBitmap)
            ++awdlMiBitmapChanges;
        awdlMiBitmap = bitmap;
        awdlMiOffsetUS = offset;
        awdlMiOptions = options;
        char text[96];
        snprintf(text, sizeof(text), "bitmap 0x%08x offset %u us options 0x%x changes %u", bitmap,
                 offset, options, awdlMiBitmapChanges);
        ITL_DIAG(setProperty("AWDLMiRequest", text));
        storeMasterIndication(data);
    }
    return result;
}

void AWDLInterface::storeMasterIndication(const apple80211_awdl_oob_request *data)
{
    const auto *raw = reinterpret_cast<const uint8_t *>(data);
    uint16_t length;
    const uint8_t *source;
    memcpy(&length, raw + 0x28, sizeof(length));
    memcpy(&source, raw + 0x30, sizeof(source));
    auto reject = [&]() {
        ++masterIndicationRejected;
        ITL_DIAG(setProperty("AWDLMiRejected", masterIndicationRejected, 32));
    };
    // The source is always a kernel buffer from the peer manager and never exceeds its capacity.
    if (reinterpret_cast<uintptr_t>(source) < 0xffffff8000000000ULL)
    {
        reject();
        return;
    }
    if (length == 0 || length > sizeof(masterIndication))
    {
        reject();
        return;
    }
    if (!ensureConfigurationLock())
    {
        reject();
        return;
    }
    // Read the peer manager's buffer once into our own copy, then validate, store and sample only
    // that copy, so the bytes checked are the bytes used even if the source changes meanwhile
    // (audit P-R05).
    auto *local = static_cast<uint8_t *>(IOMalloc(length));
    if (!local)
        return;
    memcpy(local, source, length);
    if (!AWDL::masterIndicationWellFormed(local, length))
    {
        IOFree(local, length);
        reject();
        return;
    }
    // The reader (copyMasterIndication) uses the same lock.
    IOLockLock(configurationLock);
    memcpy(masterIndication, local, length);
    masterIndicationLength = length;
    IOLockUnlock(configurationLock);
    ++masterIndicationUpdates;
    { // content changes (services) timed to the first MI out
        const uint32_t h = masterIndicationContentHashOf(local, length);
        if (h != awdlMiContentHash)
        {
            awdlMiContentHash = h;
            awdlTemplateChangeUS = uptimeMicroseconds();
            ++awdlTemplateChanges;
        }
    }
    itlSvcNoteTemplate(local, length);
    if (masterIndicationUpdates == 1 || !(masterIndicationUpdates % 64))
        {
            const AirportU32Property props1[] = {
            {"AWDLMiUpdates", masterIndicationUpdates},
            {"AWDLMiLength", length}
            };
            publishAirportU32(this, props1, nitems(props1));
        }
    // Keep the current template; its initial version is small and carries no services.
    if (awdlRawSamples && masterIndicationSampledLength != length)
    {
        masterIndicationSampledLength = length;
        if (auto *sample = OSData::withBytes(local, length))
        {
            ITL_DIAG(setProperty("AWDLMiSample", sample));
            sample->release();
        }
    }
    IOFree(local, length);
}

extern unsigned fixedChannelNumber();
extern unsigned classifyChannel();
extern bool buildAllowed();
extern const char *buildStatus();
// The card's spatial streams from the HAL MCS set: MCS 8-15 exists only with MIMO enabled and
// two receive antennas (iwx_setup_ht_rates). 0 until the set is known. Single-antenna cards (9461,
// 9462, AX101; #87) must not report two streams to macOS or peers.
static volatile int gItlAWDLCardStreams = 0;
int noteCardStreams(const struct ieee80211com *ic)
{
    if (ic && ic->ic_sup_mcs[0])
        gItlAWDLCardStreams = ic->ic_sup_mcs[1] ? 2 : 1;
    return gItlAWDLCardStreams;
}

// With -awdlcaps the driver reports two HT streams and VHT to macOS, and our TLV 7 matches.
// Two streams only while the card is not known to have one.
static bool isTwoStream()
{
    static int cached = -1;
    if (cached < 0)
    {
        int dummy = 0;
        cached = buildAllowed() && featureEnabled("-awdlcaps") &&
                         !PE_parse_boot_argn("-awdlcapshtonly", &dummy, sizeof(dummy))
                     ? 1
                     : 0;
    }
    return cached == 1 && gItlAWDLCardStreams != 1;
}

bool AWDLInterface::copyMasterIndication(uint8_t *output, size_t capacity, size_t *written,
                                            const uint8_t *execSlots)
{
    if (masterIndicationLength == 0 || output == nullptr || written == nullptr)
        return false;
    if (capacity == 0 || configurationLock == nullptr)
        return false;
    // Take a consistent snapshot under the setter's lock (audit P-R05), then build outside it.
    auto *mi = static_cast<uint8_t *>(IOMalloc(sizeof(masterIndication)));
    if (!mi)
        return false;
    IOLockLock(configurationLock);
    const size_t miLength = masterIndicationLength;
    memcpy(mi, masterIndication, miLength);
    IOLockUnlock(configurationLock);
    const bool ok = buildMITLVs(mi, miLength, output, capacity, written, execSlots);
    IOFree(mi, sizeof(masterIndication));
    return ok;
}

// The MI TLVs for our frames come from a macOS-built template (its MI, or a unicast MI under
// -awdlumi).
bool AWDLInterface::buildMITLVs(const uint8_t *mi, size_t miLength, uint8_t *output,
                                   size_t capacity, size_t *written, const uint8_t *execSlots)
{
    if (mi == nullptr || miLength == 0)
        return false;
    if (output == nullptr || written == nullptr || capacity == 0)
        return false;
    // Build into scratch and copy only on success: a partial failure must leave the caller's
    // buffer, holding the ordinary frame's template, unchanged.
    auto *scratch = static_cast<uint8_t *>(IOMalloc(capacity));
    if (!scratch)
        return false;
    size_t length = 0;
    const bool exec = execSlots != nullptr;
    AWDL::ElectionAdvert electAdvert{};
    AWDL::Clock electClock = AWDL::ownClock();
    const bool elect = clockState(&electAdvert, &electClock);
    bool built = miLength && AWDL::buildMasterIndicationTLVs(
                                 mi, miLength, localFrameAddress, scratch, capacity, &length,
                                 uint8_t(fixedChannelNumber()), uint8_t(classifyChannel()),
                                 isTwoStream(), execSlots, elect ? &electAdvert : nullptr);
    if (!built && (exec || elect))
    {
        length = 0;
        built = miLength && AWDL::buildMasterIndicationTLVs(
                                mi, miLength, localFrameAddress, scratch, capacity, &length,
                                uint8_t(fixedChannelNumber()), uint8_t(classifyChannel()),
                                isTwoStream());
    }
    if (built && length <= capacity)
    {
        memcpy(output, scratch, length);
        *written = length;
    }
    else
    {
        ITL_DIAG(setProperty("AWDLMiBuildFailed", true));
    }
    IOFree(scratch, capacity);
    return built && length <= capacity;
}

IOReturn AWDLInterface::setAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *data)
{
    const IOReturn result = nativeState.setEnabled(data);
    if (result == kIOReturnUnsupported)
    {
        ITL_DIAG(setProperty("AWDLActivationBlocked", "radio-transport-unimplemented"));
        return unsupported("setAWDL_SYNC_ENABLED");
    }
    if (result == kIOReturnSuccess && nativeState.accept)
    {
        ITL_DIAG(setProperty("AWDLSyncEnabledRequested", data->enabled, 32));
        awdlSyncOn = data->enabled ? 1 : 0;
        // The peer manager exists at this point. Refusal reasons live behind these flags.
        if (data->enabled && debugFlagsWanted && !debugFlagsSet)
        {
            debugFlagsSet = true;
            setDebugFlags(~0ULL, 0);
            ITL_DIAG(setProperty("AWDLDebugFlagsSet", true));
        }
    }
    return result;
}

IOReturn AWDLInterface::setAWDL_SYNC_STATE(apple80211_awdl_sync_state *data)
{
    const IOReturn result = nativeState.setState(data);
    if (result == kIOReturnUnsupported)
    {
        ITL_DIAG(setProperty("AWDLActivationBlocked", "radio-transport-unimplemented"));
        return unsupported("setAWDL_SYNC_STATE");
    }
    if (result == kIOReturnSuccess && nativeState.accept)
        ITL_DIAG(setProperty("AWDLSyncStateRequested", data->state, 32));
    return result;
}

// macOS derives this Mac's AWDL schedule by Apple's rules and passes it down here. The listener
// chooses its channel from received frames instead (#17, #35, #68); these values are published for
// comparison: AWDLReqSeqHeader (length, encoding, step/duplicate counts, fill channel),
// AWDLReqSeqChannels (each entry's channel number), AWDLReqSeqRaw (the full request),
// AWDLReqMasterChannel and AWDLReqSecondaryMasterChannel. With -awdlschedmacchan, the
// listener follows the secondary master channel; otherwise these are published only.
IOReturn AWDLInterface::setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(
    apple80211_awdl_sync_channel_sequence *data)
{
    const IOReturn result = storeRequested(requested_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, data,
                                           "AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE");
    if (result == kIOReturnSuccess)
        publishRequestedSequence();
    return result;
}

void AWDLInterface::publishRequestedSequence()
{
    // Read our stored copy, never the caller's buffer.
    apple80211_awdl_sync_channel_sequence copy{};
    if (readRequested(requested_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, &copy) != kIOReturnSuccess)
        return;
    // The header declares 3-byte entries, but Tahoe sends 12-byte entries: the first boot (25G241)
    // showed {channel, flags, third word} as 32-bit words (149, 0x10, 1). The channel list below
    // reads that layout; the raw copy preserves the full request so other layouts can be checked
    // offline.
    const uint8_t *bytes = reinterpret_cast<const uint8_t *>(&copy);
    const unsigned maxEntries = unsigned((sizeof(copy) - 16) / 12);
    unsigned entries = copy.length;
    if (entries > maxEntries)
        entries = maxEntries;
    uint8_t channels[(sizeof(copy) - 16) / 12] = {};
    for (unsigned i = 0; i < entries; ++i)
    {
        uint32_t channel;
        memcpy(&channel, bytes + 16 + 12 * i, sizeof(channel));
        uint8_t ch = uint8_t(channel);
        if (channel > 0xff)
            ch = 0xff;
        channels[i] = ch;
    }
    char header[96];
    snprintf(header, sizeof(header), "len=%u enc=%u step=%u dup=%u fill=%u", copy.length,
             copy.encoding, copy.step_count, copy.duplicate_count, copy.fill_channel);
    ITL_DIAG(setProperty("AWDLReqSeqHeader", header));
    if (auto *list = OSData::withBytes(channels, entries))
    {
        ITL_DIAG(setProperty("AWDLReqSeqChannels", list));
        list->release();
    }
    if (auto *raw = OSData::withBytes(&copy, unsigned(sizeof(copy))))
    {
        ITL_DIAG(setProperty("AWDLReqSeqRaw", raw));
        raw->release();
    }
    ITL_DIAG(setProperty("AWDLReqSeqSets", ++requestedSequenceSets, 32));
    if (entries == 16 && copy.step_count == 3)
    { // macOS's plan hand-off
        ++awdlPlanVersion;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        memcpy(awdlPlanChannels, channels, 16);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        ++awdlPlanVersion;
    }
}

IOReturn AWDLInterface::setAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *data)
{
    const IOReturn result =
        storeRequested(requested_AWDL_MASTER_CHANNEL, data, "AWDL_MASTER_CHANNEL");
    apple80211_awdl_master_channel copy{};
    if (result == kIOReturnSuccess &&
        readRequested(requested_AWDL_MASTER_CHANNEL, &copy) == kIOReturnSuccess)
        ITL_DIAG(setProperty("AWDLReqMasterChannel", copy.master_channel, 32));
    return result;
}

IOReturn
AWDLInterface::setAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *data)
{
    const IOReturn result = storeRequested(requested_AWDL_SECONDARY_MASTER_CHANNEL, data,
                                           "AWDL_SECONDARY_MASTER_CHANNEL");
    apple80211_awdl_secondary_master_channel copy{};
    if (result == kIOReturnSuccess &&
        readRequested(requested_AWDL_SECONDARY_MASTER_CHANNEL, &copy) == kIOReturnSuccess)
    {
        ITL_DIAG(setProperty("AWDLReqSecondaryMasterChannel", copy.secondary_master_channel, 32));
        awdlReqSecondaryMaster = copy.secondary_master_channel;
    }
    return result;
}

IOReturn AWDLInterface::setAWDL_SYNC_FRAME_TEMPLATE(apple80211_awdl_sync_frame_template *data)
{
    if (data == nullptr)
        return kIOReturnBadArgument;
    if (data->version > APPLE80211_VERSION)
        return kIOReturnBadArgument;
    if (!configurationLock)
        return kIOReturnNotReady;
    // This native protocol callback receives a kernel-owned payload already
    // marshalled by IO80211Family. Keep a bounded copy, never the pointer.
    IOLockLock(configurationLock);
    const IOReturn result = frameTemplate.set(data->payload, data->payload_len);
    IOLockUnlock(configurationLock);

    if (result == kIOReturnSuccess)
    {
        ITL_DIAG(setProperty("AWDLTemplateStored", data->payload_len != 0));
        ITL_DIAG(setProperty("AWDLLastStoredRequest", "AWDL_SYNC_FRAME_TEMPLATE"));
    }
    return result;
}

IOReturn AWDLInterface::copyFrameConfiguration(FrameConfiguration *output)
{
    if (!output)
        return kIOReturnBadArgument;
    if (!configurationLock || !nativeStarted)
        return kIOReturnNotReady;
    IOLockLock(configurationLock);
    apple80211_awdl_sync_params parameters = {};
    const IOReturn status = requested_AWDL_SYNC_PARAMS.get(&parameters);
    const size_t length = frameTemplate.size();
    if (status != kIOReturnSuccess && status != kIOReturnNotReady)
    {
        IOLockUnlock(configurationLock);
        return kIOReturnNotReady;
    }
    if (length == 0)
    {
        IOLockUnlock(configurationLock);
        return kIOReturnNotReady;
    }
    // Template replacement and requested-settings updates share this lock.
    // No borrowed native template pointer escapes the interface boundary.
    const IOReturn result = frameTemplate.copy(output->staticTLVs, sizeof(output->staticTLVs));
    if (result == kIOReturnSuccess)
    {
        output->parameters = parameters;
        output->hasRequestedTiming = status == kIOReturnSuccess;
        memcpy(output->address, localFrameAddress, sizeof(localFrameAddress));
        output->templateLength = length;
    }
    IOLockUnlock(configurationLock);
    return result;
}

void AWDLInterface::observeDataFrame(const uint8_t *frame, size_t length)
{
    if (!nativeStarted || !rxPool || !queueWorkLoop || !queueWorkLoop->inGate())
    {
        ++awdlRxDisabled;
        return;
    }
    if (!dataDeliverEnabled && (!dataCopyProbeEnabled || dataCopyAttempts >= 8))
    {
        ++awdlRxDisabled;
        return;
    }

    AWDL::DataFrameView view;
    if (AWDL::parseDataFrame(frame, length, true, &view) != AWDL::ParseResult::Valid)
    {
        ++awdlRxParseBad;
        return;
    }

    // Copy only multicast or our local AWDL destination; discard self-echoes.
    const bool multicast = (*view.destination & 1) != 0;
    const bool addressedToUs = memcmp(view.destination, localFrameAddress, 6) == 0;
    if (!multicast && !addressedToUs)
    {
        ++awdlRxNotOurs; // e.g. sent to an address macOS rotated away from
        return;
    }
    if (memcmp(view.source, localFrameAddress, 6) == 0)
    {
        ++awdlRxSelf;
        return;
    }
#if defined(ITL_AWDL_LLW)
    // Plain RFC 1042 is llw0 traffic by definition; a rule claim also diverts to llw0.
    if (view.ip.rfc1042)
    {
        if (companionInterface != nullptr && dataDeliverEnabled && companionInterface->wants(view))
            companionInterface->deliver(view);
        return;
    }
    if (companionInterface != nullptr && dataDeliverEnabled && companionInterface->wants(view))
    {
        companionInterface->deliver(view);
        return;
    }
#endif
    if (view.ip.minExtension != 3 || view.ip.presence != 4)
    {
        ++awdlRxMetaOther;
        awdlRxMetaLast = uint32_t(view.ip.minExtension) << 8 | view.ip.presence;
    }

    ++dataCopyAttempts;
    auto *pool = reinterpret_cast<SkyPoolView *>(rxPool);
    SkyPacketView *packet = nullptr;
    const IOReturn allocated = pool->allocatePacket(1, &packet, 1);
    bool copied = false;
    IOReturn prepared = kIOReturnNotReady, completed = kIOReturnNotReady;

    if (allocated != kIOReturnSuccess || !packet)
        ++awdlRxAllocFail;

    if (allocated == kIOReturnSuccess && packet)
    {
        prepared = packet->prepareWithQueue(packetQueues[2], 0, 0);
        const size_t wanted = 14 + view.ip.length;

        bool ready = prepared == kIOReturnSuccess;
        if (ready)
            ready = packet->getPacketBufferCount() == 1;
        if (ready)
            ready = packet->setDataLength(unsigned(wanted)) == kIOReturnSuccess;
        if (ready)
            ready = packet->getDataLength() == wanted;
        if (!ready)
            ++awdlRxPrepFail;

        if (ready)
        {
            auto *bytes = reinterpret_cast<uint8_t *>(packet->getDataVirtualAddress());
            if (bytes)
            {
                size_t written = 0;
                const bool built = AWDL::copyDataEthernet(view, bytes, wanted, &written) ==
                                   AWDL::BuildResult::Ready;
                const bool dstOk = !memcmp(bytes, view.destination, 6);
                const bool srcOk = !memcmp(bytes + 6, view.source, 6);
                const bool ethTypeOk = bytes[12] == 0x86 && bytes[13] == 0xdd;
                const bool payOk = !memcmp(bytes + 14, view.ip.bytes, view.ip.length);
                copied = built && written == wanted && dstOk && srcOk && ethTypeOk && payOk;

                if (!copied)
                    ++awdlRxCopyFail;

                if (copied && dataDeliverEnabled)
                {
                    // Use the same framing a software Ethernet driver presents to the stack.
                    IOReturn delivered = itlPacketSetHeadroom(packet, 0);
                    if (delivered == kIOReturnSuccess)
                        delivered = itlPacketSetLinkHeaderLength(packet, 14);
                    if (delivered == kIOReturnSuccess)
                        delivered = itlRxEnqueue(packetQueues[3], &packet, 1, 0);

                    if (delivered == kIOReturnSuccess)
                    {
                        // The queue now owns the packet; do not touch or return it.
                        ++dataDelivered;
                        ++awdlRxDelivered;
                        if (dataDelivered == 1 || !(dataDelivered % 16))
                            ITL_DIAG(setProperty("AWDLDataDelivered", dataDelivered, 32));
                        return;
                    }

                    ++dataDeliverFailed;
                    ++awdlRxQueueFail;
                    if (dataDeliverFailed == 1 || !(dataDeliverFailed % 32))
                        noteQueueState("AWDLQueueStateRefused");
                    const AirportU32Property props2[] = {
                    {"AWDLDataDeliverFailed", dataDeliverFailed},
                    {"AWDLDataDeliverLastError", delivered}
                    };
                    publishAirportU32(this, props2, nitems(props2));
                }
                bzero(bytes, wanted);
            }
        }

        const auto reset = packet->setDataLength(0);
        completed = packet->completeWithQueue(packetQueues[2], 0, 0);
        copied = copied && reset == kIOReturnSuccess && completed == kIOReturnSuccess;
        pool->deallocatePacket(packet);
    }

    if (copied)
        ++dataCopySuccess;

    // Unbounded delivery must not write a registry entry for every failed frame.
    if (dataCopyAttempts > 16 && (dataCopyAttempts % 64))
        return;
    const AirportU32Property props3[] = {
    {"AWDLDataCopyAttempts", dataCopyAttempts},
    {"AWDLDataCopySuccess", dataCopySuccess},
    {"AWDLDataCopyLastAllocation", allocated},
    {"AWDLDataCopyLastPrepare", prepared},
    {"AWDLDataCopyLastComplete", completed}
    };
    publishAirportU32(this, props3, nitems(props3));
    // Native RX enqueue, peer admission and data delivery are deliberately absent.
}

IOReturn AWDLInterface::receiveManagementFrame(IO80211Controller *controller,
                                                  const uint8_t *frame, size_t length,
                                                  uint32_t channel, int32_t rssi)
{
    if (!nativeStarted)
        return kIOReturnNotReady;
    if (!queueWorkLoop)
        return kIOReturnNotReady;
    if (!queueWorkLoop->inGate())
        return kIOReturnNotReady;
#if __IO80211_TARGET == __MAC_14_4
    auto *pool = itlGetInterfaceMgmtFramePool(this); // Sonoma: the virtual interface owns the pool
#else
    auto *pool = itlGetMgmtFramePool(controller);
#endif
    if (!pool)
        return kIOReturnNotReady;
    struct Sink
    {
        IO80211BufferPool *pool;
        AWDLInterface *interface;
        IO80211Buffer *acquire()
        {
            return pool->getBuffer();
        }
        void *bytes(IO80211Buffer *p)
        {
            return p->getBytesNoCopy();
        }
        size_t capacity(IO80211Buffer *p)
        {
            return p->getCapacity();
        }
        void giveBack(IO80211Buffer *p)
        {
            p->returnBuffer();
        }
        void setLength(IO80211Buffer *p, size_t n)
        {
            p->setLength(n);
        }
        void submit(IO80211Buffer *p, AWDL::ManagementMetadata *metadata)
        {
            itlSubmitMgmtFrame(interface, p, 12, metadata, sizeof(*metadata));
        }
    } sink = {pool, this};
    // Read-only evidence: keep the first frames the radio delivers, so the peer's action/UMI
    // payloads can be inspected byte for byte. Stops after a small sample to stay off the hot path.
    {
        static uint32_t rxSeen, rxStored, rxReplies;
        ++rxSeen;
        ITL_DIAG(setProperty("AWDLMgmtRxSeen", rxSeen, 32));
        // Track whatever peer the traffic registration asked us to serve: its action replies
        // (AF status, UMI status) come addressed to this interface, its master indications do not.
        const uint8_t *probePeer = awdlRtPeerAddr;
        const bool peerKnown = probePeer[0] || probePeer[1] || probePeer[2] || probePeer[3] ||
                               probePeer[4] || probePeer[5];
        (void)peerKnown;   // 仅探针使用
        const bool toUs = frame && length > 24 && memcmp(frame + 4, localFrameAddress, 6) == 0;
        if (toUs)
        {
            ++rxReplies;
            ITL_DIAG(setProperty("AWDLMgmtRxReplySeen", rxReplies, 32));
            // The transmitter of a frame addressed to this interface is the station an RTG
            // session is for (the iPad during Sidecar). macOS's registration arrives with a zero
            // peer address, so this is the identity the peer cache and the group are keyed on.
            if (memcmp(frame + 10, localFrameAddress, 6) != 0)
            {
                memcpy(awdlRxPeerAddr, frame + 10, sizeof(awdlRxPeerAddr));
                awdlRxPeerUS = uptimeMicroseconds();
                awdlRxPeerValid = true;
            }
            // Self-built real-time group: a frame the served peer addresses to this interface is its
            // confirmation, so mark the entry here instead of waiting on the native status machine.
            if (memcmp(frame + 10, umiPeer, 6) == 0)
            {
                awdlRtgLastConfirmUS = uptimeMicroseconds();
                if (!awdlRtgSelfConfirmed)
                {
                    awdlRtgSelfConfirmed = true;
                    ITL_DIAG(setProperty("AWDLRTGTableCount", 1, 32));
                }
            }
            if (memcmp(frame + 10, umiPeer, 6) == 0)
            {
                ITL_DIAG(setProperty("AWDLRTGConfirmCount", ++rtgConfirmCount, 32));
                // A peer that has taken the group echoes TLV 1f back; look for it in its replies so
                // acceptance is measured instead of assumed.
                for (size_t off = 24; off + 20 <= (size_t)length; ++off)
                {
                    if (frame[off] != 0x1f || frame[off + 1] != 0x11 || frame[off + 2] != 0)
                        continue;
                    static uint32_t rxRtgTlv;
                    ITL_DIAG(setProperty("AWDLMgmtRxRtgTlv", ++rxRtgTlv, 32));
                    char rtg[64];
                    for (size_t i = 0; i < 17; ++i)
                        snprintf(rtg + 3 * i, 4, "%02x ", frame[off + 3 + i]);
                    rtg[3 * 16 + 2] = '\0';
                    ITL_DIAG(setProperty("AWDLMgmtRxRtgBody", rtg));
                    break;
                }
            }
        }
        if (toUs && rxStored < 4)
        {
            const size_t shown = length < 1024 ? length : 1024;
            char hex[3 * 1024 + 1];
            for (size_t i = 0; i < shown; ++i)
                snprintf(hex + 3 * i, 4, "%02x ", frame[i]);
            hex[3 * shown] = '\0';
            char key[32];
            snprintf(key, sizeof(key), "AWDLMgmtRxAf%u", rxStored);
            ITL_DIAG(setProperty(key, hex));
            snprintf(key, sizeof(key), "AWDLMgmtRxAf%uLen", rxStored);
            ITL_DIAG(setProperty(key, (uint32_t)length, 32));
            ++rxStored;
            ITL_DIAG(setProperty("AWDLMgmtRxAfCount", rxStored, 32));
        }
    }
    uint32_t band = APPLE80211_C_FLAG_5GHZ;
    if (channel <= 14)
        band = APPLE80211_C_FLAG_2GHZ;
    const IOReturn result = AWDL::copyManagementFrame(sink, frame, length, channel, band, rssi);
    if (result == kIOReturnSuccess)
    {
        ++managementSubmissions;
        // Count submissions only; native peer acceptance would need separate evidence.
        if (managementSubmissions == 1 || !(managementSubmissions % 100))
            ITL_DIAG(setProperty("AWDLManagementSubmissions", managementSubmissions, 32));
    }
    return result;
}

// Both per-queue flags enqueuePackets requires: IOEventSource's enabled state and
// the native flag at +0xcc, set only by IOSkywalkPacketQueue::initialize (25G241).
void AWDLInterface::noteQueueState(const char *key)
{
    char state[64] = {};
    size_t used = 0;
    static const char *const names[] = {"txs", "txc", "rxs", "rxc"};
    for (unsigned i = 0; i < 4 && packetQueues[i] && used + 1 < sizeof(state); ++i)
    {
        const int r =
            snprintf(state + used, sizeof(state) - used, "%s %u %u; ", names[i],
                     packetQueues[i]->isEnabled() ? 1U : 0U,
                     unsigned(reinterpret_cast<const uint8_t *>(packetQueues[i])[0xcc] & 1));
        if (r > 0)
        {
            const size_t rem = sizeof(state) - 1 - used;
            used += size_t(r) < rem ? size_t(r) : rem;
        }
    }
    ITL_DIAG(setProperty(key, state));
}

// Buffer size for the awdl0 packet pools (used by PoolOptions in initializeNetwork).
static constexpr UInt32 kItlAWDLPacketBufferSize = 2048;

// Frame in an outbound packet: one buffer, with data offset and length inside it.
// The transmit copy once trusted both (audit P-A03), and the sample ignored the offset (audit D02).
static const uint8_t *itlPacketFrame(SkyPacketView *packet, UInt32 *lengthOut)
{
    if (!packet || !lengthOut || packet->getPacketBufferCount() != 1)
        return nullptr;
    const auto *base = reinterpret_cast<const uint8_t *>(packet->getDataVirtualAddress());
    if (!base)
        return nullptr;
    const UInt32 offset = itlPacketGetDataOffset(packet);
    const UInt32 length = packet->getDataLength();
    if (!SkyCopy::frameInBuffer(offset, length, kItlAWDLPacketBufferSize))
        return nullptr;
    *lengthOut = length;
    return base + offset;
}

void AWDLInterface::noteTransmit(IOSkywalkPacket *const *packets, UInt32 count)
{
    ++transmitCallbacks;
    transmitPackets += count;
    if (transmitCallbacks == 1 || !(transmitCallbacks % 64))
    {
        const AirportU32Property props4[] = {
        {"AWDLTxCallbacks", transmitCallbacks},
        {"AWDLTxPacketsOffered", transmitPackets}
        };
        publishAirportU32(this, props4, nitems(props4));
    }
    if (!awdlRawSamples || transmitSampled)
        return;
    if (!packets || !count || !packets[0])
        return;
    UInt32 length = 0;
    const auto *bytes = itlPacketFrame(reinterpret_cast<SkyPacketView *>(packets[0]), &length);
    if (!bytes || !length)
        return;
    transmitSampled = true;
    if (auto *sample = OSData::withBytes(bytes, min(length, 128U)))
    {
        ITL_DIAG(setProperty("AWDLTxSample", sample));
        sample->release();
    }
}

// Accepts every packet it can hold for completion, so the ring never stalls on the radio.
// radio. Frames that do not fit the queue or are not ours are dropped, as a full NIC would.
UInt32 AWDLInterface::acceptTransmit(IOSkywalkPacket *const *packets, UInt32 count)
{
    UInt32 accepted = 0;
    for (; accepted < count && transmitDoneCount < transmitFrameCount; ++accepted)
    {
        UInt32 length = 0;
        const auto *bytes =
            itlPacketFrame(reinterpret_cast<SkyPacketView *>(packets[accepted]), &length);
        bool queued = false;
        if (bytes && length >= 14 && length <= sizeof(transmitFrames->bytes) && transmitFrames &&
            transmitQueued < transmitFrameCount)
        {
            auto &frame = transmitFrames[(transmitHead + transmitQueued) % transmitFrameCount];
            memcpy(frame.bytes, bytes, length);
            frame.length = uint16_t(length);
            frame.llw = false;
            ++transmitQueued;
            queued = true;
        }
        if (!queued)
            ++transmitDropped;
        transmitDone[transmitDoneCount++] = packets[accepted];
    }
    transmitAccepted += accepted;
    return accepted;
}

bool AWDLInterface::queueCompanionTransmit(const uint8_t *ethernet, size_t length)
{
    if (!dataTransmitEnabled || !ethernet || length < 14 || length > llwFrameBytes)
        return false;
    if (llwQueued >= llwFrameCapacity) {
        ++llwDropped;
        return false;
    }
    auto &frame = llwFrames[(llwHead + llwQueued) % llwFrameCapacity];
    memcpy(frame.bytes, ethernet, length);
    frame.length = uint16_t(length);
    AWDL::touchRealtime(uptimeMicroseconds());
    ++llwQueued;
    return true;
}

bool AWDLInterface::queueActionFrame(const uint8_t *frame, size_t length)
{
    if (!frame || length < 24 || length > actionFrameBytes)
        return false;
    if (actionQueued >= actionFrameCapacity) {
        ++actionDropped;
        return false;
    }
    auto &slot = actionFrames[(actionHead + actionQueued) % actionFrameCapacity];
    memcpy(slot.bytes, frame, length);
    slot.length = uint16_t(length);
    ++actionQueued;
    ++actionAccepted;
    return true;
}

bool AWDLInterface::popTransmit(uint8_t *output, size_t available, size_t *written,
                                   const uint8_t *holdPayloadFor, bool holdEverySize,
                                   const AWDL::TxPassList *pass,
                                   const AWDL::TxPassList *holdList)
{
    ++transmitDepthBins[AWDL::depthBin(transmitQueued + parkedQueued)];
    // Raw action frames (UMI, sidecar control) are complete 802.11 management
    // frames; send them unchanged before any Ethernet-derived data.
    if (actionQueued)
    {
        const auto &slot = actionFrames[actionHead];
        const size_t length = slot.length;
        actionHead = (actionHead + 1) % actionFrameCapacity;
        --actionQueued;
        if (length <= available)
        {
            memcpy(output, slot.bytes, length);
            *written = length;
            return true;
        }
        ++actionDropped;
    }
    // #155 point 2: llw0's own FIFO drains ahead of awdl0's bulk ring, and it bypasses every peer hold:
    // its frames are QoS TID 7 RFC 1042 and belong to no AWDL peer list.
    while (llwQueued)
    {
        const auto &head = llwFrames[llwHead];
        const auto result = AWDL::buildDataFrameFromEthernet(head.bytes, head.length,
                                                            localFrameAddress, transmitSequence,
                                                            output, available, written, true);
        llwHead = (llwHead + 1) % llwFrameCapacity;
        --llwQueued;
        ++llwPopped;
        if (result == AWDL::BuildResult::Ready)
        {
            ++transmitSequence;
            return true;
        }
    }
    // Whether a peer's unicast data must wait: the peer held by the radio (holdPayloadFor), a
    // further-slot peer that cannot accept frames (holdList, -awdlmultipeer), or, while the
    // listener visits a second channel
    // (-awdlschedsecond), every peer not on that channel (pass).
    auto listHeld = [&](const uint8_t *addr) { return holdList && holdList->contains(addr); };
    auto peerHeld = [&](const uint8_t *addr)
    {
        return (holdPayloadFor && AWDL::sameAddress(addr, holdPayloadFor)) || listHeld(addr) ||
               (pass && pass->holds(addr));
    };
    auto findParked = [&](const uint8_t *addr) -> int
    {
        for (unsigned i = 0; i < parkedPeerCount; ++i)
            if (AWDL::sameAddress(parkedPeerTable[i].addr, addr))
                return int(i);
        return -1;
    };
    // parkedPeer identifies the peer with the oldest parked frame, as it did for the single parked
    // peer before.
    auto notePeer = [&]()
    {
        uint32_t oldest = 0;
        for (unsigned i = 0; i < parkedPeerCount; ++i)
        {
            const uint32_t order = parkedFrames[parkedPeerTable[i].first].order;
            if (!i || int32_t(order - oldest) < 0)
            {
                oldest = order;
                memcpy(parkedPeer, parkedPeerTable[i].addr, sizeof(parkedPeer));
            }
        }
    };
    // Parked frames first: among peers no longer held, the earliest-parked peer and its oldest
    // frame.
    while (parkedQueued)
    {
        int pick = -1;
        uint32_t oldest = 0;
        for (unsigned i = 0; i < parkedPeerCount; ++i)
        {
            const uint32_t order = parkedFrames[parkedPeerTable[i].first].order;
            if (!peerHeld(parkedPeerTable[i].addr) && (pick < 0 || int32_t(order - oldest) < 0))
            {
                pick = int(i);
                oldest = order;
            }
        }
        if (pick < 0)
            break;
        auto &peer = parkedPeerTable[pick];
        const unsigned index = peer.first;
        auto &frame = parkedFrames[index];
        const auto result =
            AWDL::buildDataFrameFromEthernet(frame.bytes, frame.length, localFrameAddress,
                                                transmitSequence, output, available, written, frame.llw);
        peer.first = frame.next;
        if (!--peer.count)
        {
            parkedPeerTable[pick] = parkedPeerTable[--parkedPeerCount];
        }
        frame.length = 0; // an empty slot until the ring's head passes it
        --parkedQueued;
        while (parkedUsed && !parkedFrames[parkedHead].length)
        {
            parkedHead = (parkedHead + 1) % parkedFrameCount;
            --parkedUsed;
        }
        notePeer();
        ++transmitPopped;
        if (result == AWDL::BuildResult::Ready)
        {
            ++transmitSequence;
            return true;
        }
        ++transmitDropped;
    }
    while (transmitQueued)
    {
        const auto &frame = transmitFrames[transmitHead];
        const auto result =
            AWDL::buildDataFrameFromEthernet(frame.bytes, frame.length, localFrameAddress,
                                                transmitSequence, output, available, written);
        // Hold frames destined for the capped peer. With holdEverySize (iface160), every unicast
        // data frame for it qualifies: a short frame let through would overtake held packets of the
        // same QUIC connection on the listener's unpaused queue, and QUIC treats overtaken packets
        // as lost. Without it, only payload-sized frames qualify, as on iface157 to iface159. Held
        // frames are parked in order, so frames behind them for other peers still pass; once any of
        // its frames are parked, all later frames from that peer join them. A peer held by the pass
        // list (another channel) waits regardless of size: it is not there to receive. Group frames
        // wait under their group address while the list is active, since home-channel peers would
        // miss them; they are only parked then, so without a list they pass as before.
        const bool dataFrame = result == AWDL::BuildResult::Ready && output[0] == 0x08;
        const bool unicastData = dataFrame && !(output[4] & 1);
        const bool heldByPeer = unicastData && holdPayloadFor &&
                                (holdEverySize || *written >= 1200) &&
                                AWDL::sameAddress(output + 4, holdPayloadFor);
        const bool heldByList = unicastData && listHeld(output + 4);
        const bool heldByPass = dataFrame && pass && pass->holds(output + 4);
        const bool held = heldByPeer || heldByList || heldByPass;
        const int parkedAt = dataFrame && parkedQueued ? findParked(output + 4) : -1;
        const bool behindParked = parkedAt >= 0;
        if (held || behindParked)
        {
            const bool shortFrame = *written < 1200;
            // A frame held only by the pass list (another channel) may use half the ring; the rest
            // is reserved for home-channel holds, so a visit cannot fill it and stall awdl0 behind
            // a held frame after returning.
            const bool passOnly = !(unicastData && holdPayloadFor &&
                                    AWDL::sameAddress(output + 4, holdPayloadFor)) &&
                                  !(unicastData && listHeld(output + 4)) && pass &&
                                  pass->holds(output + 4);
            const bool roomForPass = !passOnly || parkedUsed < parkedFrameCount / 2;
            if (parkedFrames && parkedUsed < parkedFrameCount && roomForPass &&
                (behindParked || parkedPeerCount < parkedPeerMax))
            {
                const unsigned index = (parkedHead + parkedUsed) % parkedFrameCount;
                auto &slot = parkedFrames[index];
                slot.length = frame.length;
                slot.llw = frame.llw;
                slot.next = 0xffff;
                slot.order = ++parkedSerial;
                memcpy(slot.bytes, frame.bytes, frame.length);
                if (behindParked)
                {
                    auto &peer = parkedPeerTable[parkedAt];
                    parkedFrames[peer.last].next = uint16_t(index);
                    peer.last = uint16_t(index);
                    ++peer.count;
                }
                else
                {
                    auto &peer = parkedPeerTable[parkedPeerCount++];
                    memcpy(peer.addr, output + 4, sizeof(peer.addr));
                    peer.first = peer.last = uint16_t(index);
                    peer.count = 1;
                }
                ++parkedUsed;
                ++parkedQueued;
                parkedPeak = max(parkedPeak, parkedQueued);
                notePeer();
                ++transmitParked;
                if (shortFrame)
                    ++transmitHeldShort;
                transmitHead = (transmitHead + 1) % transmitFrameCount;
                --transmitQueued;
                continue;
            }
            if (parkedFrames && parkedUsed < parkedFrameCount)
                ++parkedTableFull; // room in the ring, but every peer entry is taken
            // If it cannot be parked, it waits at the head and everything behind it waits as
            // before. Only once per frame, not per attempt; the pump retries every millisecond.
            if (shortFrame && transmitHeldMark != transmitPopped + 1)
            {
                transmitHeldMark = transmitPopped + 1;
                ++transmitHeldShort;
            }
            return false;
        }
        transmitHead = (transmitHead + 1) % transmitFrameCount;
        --transmitQueued;
        ++transmitPopped;
        if (result == AWDL::BuildResult::Ready)
        {
            if (parkedQueued)
                ++transmitPassed; // Went ahead of the held peer's frames.
            ++transmitSequence;
            return true;
        }
        ++transmitDropped;
    }
    return false;
}

bool AWDLInterface::popTransmitFor(uint8_t *output, size_t available, size_t *written,
                                      const uint8_t *destination, size_t maxLength)
{
    if (!output || !written || !destination || parkedQueued || !transmitQueued)
        return false;
    // #155 point 2: while any llw0 frame waits in its own FIFO, no A-MSDU packing runs here; popTransmit
    // sends those first with their QoS TID 7 + RFC 1042 layout.
    if (llwQueued)
        return false;
    const auto &frame = transmitFrames[transmitHead];
    if (frame.length < 14 || !AWDL::sameAddress(frame.bytes, destination))
        return false;
    size_t length = 0;
    const auto result = AWDL::buildDataFrameFromEthernet(
        frame.bytes, frame.length, localFrameAddress, transmitSequence, output, available, &length);
    if (result != AWDL::BuildResult::Ready || length > maxLength || output[0] != 0x08 ||
        (output[4] & 1) || !AWDL::sameAddress(output + 4, destination))
        return false; // left for popTransmit, which handles it as before (a bad one is dropped
                      // there)
    transmitHead = (transmitHead + 1) % transmitFrameCount;
    --transmitQueued;
    ++transmitPopped;
    ++transmitSequence;
    *written = length;
    return true;
}

bool AWDLInterface::serviceTransmit()
{
    if (transmitDoneCount)
    {
        const unsigned count = min(transmitDoneCount, 32U);
        const IOReturn result =
            itlTxComplete(packetQueues[1], reinterpret_cast<void *const *>(transmitDone), count, 0);
        if (result == kIOReturnSuccess)
        {
            transmitDoneCount -= count;
            memmove(transmitDone, transmitDone + count,
                    transmitDoneCount * sizeof(transmitDone[0]));
            transmitCompleted += count;
        }
        else
        {
            ITL_DIAG(setProperty("AWDLTxCompleteLastError", result, 32));
        }
    }
    if (transmitCompleted != transmitLastPublished)
    {
        transmitLastPublished = transmitCompleted;
        const AirportU32Property props5[] = {
        {"AWDLTxAccepted", transmitAccepted},
        {"AWDLTxCompleted", transmitCompleted},
        {"AWDLTxDropped", transmitDropped},
        {"AWDLTxParked", transmitParked},
        {"AWDLTxParkedPeak", parkedPeak},
        {"AWDLTxParkTableFull", parkedTableFull},
        {"AWDLTxPassedParked", transmitPassed}
        };
        publishAirportU32(this, props5, nitems(props5));
        if (auto *depths = OSData::withBytes(transmitDepthBins, sizeof(transmitDepthBins)))
        {
            ITL_DIAG(setProperty("AWDLTxDepthBins", depths));
            depths->release();
        }
    }
    return transmitQueued || parkedQueued || llwQueued || transmitDoneCount;
}

UInt32 AWDLInterface::rejectTransmit(OSObject *owner, IOSkywalkTxSubmissionQueue *,
                                        IOSkywalkPacket *const *packets, UInt32 count, void *)
{
    // Native legacyDequeue reads this as an accepted-packet count and stops on zero
    // without retrying. The queue keeps ownership until an AWDL radio transport
    // exists; only record that macOS attempted a send.
    if (auto *interface = OSDynamicCast(AWDLInterface, owner))
    {
        interface->noteTransmit(packets, count);
        if (interface->dataTransmitEnabled)
            return interface->acceptTransmit(packets, count);
    }
    return 0;
}

UInt32 AWDLInterface::deferReceive(OSObject *owner, IOSkywalkRxSubmissionQueue *,
                                      IOSkywalkPacket *const *, UInt32, void *)
{
    if (auto *interface = OSDynamicCast(AWDLInterface, owner))
    {
        ++interface->receiveSupplyCallbacks;
        if (interface->receiveSupplyCallbacks == 1 || !(interface->receiveSupplyCallbacks % 64))
            ITL_DIAG(interface->setProperty("AWDLRxSupplyCallbacks", interface->receiveSupplyCallbacks,
                                   32));
    }
    return 0;
}

// Return every packet still held for completion to Skywalk while the completion queue still
// exists. Otherwise, accepted but incomplete packets remained ours after the queues
// and pools were freed.
void AWDLInterface::drainTransmitDone()
{
    if (!transmitDoneCount)
        return;
    if (addedQueues > 1 && packetQueues[1])
    {
        while (transmitDoneCount)
        {
            const unsigned count = min(transmitDoneCount, 32U);
            const IOReturn result = itlTxComplete(
                packetQueues[1], reinterpret_cast<void *const *>(transmitDone), count, 0);
            if (result != kIOReturnSuccess)
            {
                ITL_DIAG(setProperty("AWDLTxCompleteLastError", result, 32));
                break;
            }
            transmitDoneCount -= count;
            memmove(transmitDone, transmitDone + count,
                    transmitDoneCount * sizeof(transmitDone[0]));
            transmitCompleted += count;
        }
    }
    // Anything left can no longer be completed; never hand it to a later queue.
    if (transmitDoneCount)
        ITL_DIAG(setProperty("AWDLTxAbandonedAtStop", transmitDoneCount, 32));
    transmitDoneCount = 0;
}

void AWDLInterface::releaseNetworkResources()
{
    // Run in the queues' work loop like serviceTransmit, so the two never overlap. Always, and in
    // one action: stop accepting, disable the submission queue, then drain. Previously the drain
    // ran only when packets were held at an outside check, and transmit stayed enabled until the
    // queues were removed below, so a callback in between could park packets that nothing would
    // complete (audit P-R03).
    if (queueWorkLoop)
        queueWorkLoop->runAction(
            [](OSObject *owner, void *, void *, void *, void *) -> IOReturn
            {
                auto *self = static_cast<AWDLInterface *>(owner);
                self->dataTransmitEnabled = false;
                if (self->addedQueues > 0 && self->packetQueues[0])
                    self->packetQueues[0]->disable();
                self->drainTransmitDone();
                return kIOReturnSuccess;
            },
            this);
    else
        dataTransmitEnabled = false;
    transmitQueued = 0;
    llwQueued = 0;
    transmitHead = 0;
    // The held peer's copies are released with their originating queue.
    parkedQueued = 0;
    parkedHead = 0;
    parkedUsed = parkedPeerCount = 0;
    if (registrationAttempted)
    {
        registrationAttempted = false;
        deregisterEthernetInterface(0);
    }
    for (UInt32 i = addedQueues; i; --i)
    {
        packetQueues[i - 1]->disable();
        queueWorkLoop->removeEventSource(packetQueues[i - 1]);
    }
    addedQueues = 0;
    for (auto &queue : packetQueues)
        OSSafeReleaseNULL(queue);
    OSSafeReleaseNULL(txPool);
    OSSafeReleaseNULL(rxPool);
    OSSafeReleaseNULL(queueWorkLoop);
}

// #13: on Sequoia 15.8 awdl0 is missing even though this interface has "BSD Name" = awdl0. The
// BSD client writes that name before creating the ifnet, so a failed start and a later detach look
// identical externally. Each entry records time since boot, the client class, whether that
// client is terminating (detach) or still active (failed start), the responsible process,
// and for closes/finalisations the unslid return addresses, which map onto the build's
// boot kernel collection. This changes no behavior.
void AWDLInterface::noteClientEvent(const char *what, IOService *client, long result, bool trace)
{
    uint64_t now = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &now);
    char process[32] = {};
    proc_selfname(process, sizeof(process));
    // Open, close and BSD attach may run on different threads: one lock covers the row, counter and
    // published list (audit D01).
    IOLock *lock = ensureConfigurationLock();
    if (!lock)
        return;
    IOLockLock(lock);
    const char *name = "-";
    if (client && client->getMetaClass())
        name = client->getMetaClass()->getClassName();
    char *entry = clientEvents[clientEventCount % clientEventCapacity];
    int used = snprintf(entry, sizeof(clientEvents[0]), "%llu ms %s %s r=%ld inactive=%d proc=%s",
                        now / 1000000ULL, what, name, result,
                        client ? int(client->isInactive()) : -1, process);
    if (trace && used > 0 && size_t(used) < sizeof(clientEvents[0]))
    {
        void *frames[8] = {};
        const unsigned depth = OSBacktrace(frames, 8);
        for (unsigned i = 1; i < depth && size_t(used) < sizeof(clientEvents[0]) - 20; ++i)
        {
            vm_offset_t unslid = 0;
            vm_kernel_unslide_or_perm_external(vm_offset_t(frames[i]), &unslid);
            const int r = snprintf(entry + used, sizeof(clientEvents[0]) - size_t(used), " %lx",
                                   (unsigned long)unslid);
            if (r <= 0)
                break;
            const size_t rem = sizeof(clientEvents[0]) - 1 - size_t(used);
            used += int(size_t(r) < rem ? size_t(r) : rem);
        }
    }
    ++clientEventCount;
    if (OSArray *list = OSArray::withCapacity(clientEventCapacity))
    {
        unsigned count = clientEventCount;
        if (count > clientEventCapacity)
            count = clientEventCapacity;
        for (unsigned i = clientEventCount - count; i < clientEventCount; ++i)
        {
            if (OSString *text = OSString::withCString(clientEvents[i % clientEventCapacity]))
            {
                list->setObject(text);
                text->release();
            }
        }
        ITL_DIAG(setProperty("AWDLClientEvents", list));
        list->release();
    }
    ITL_DIAG(setProperty("AWDLClientEventCount", clientEventCount, 32));
    IOLockUnlock(lock);
}

bool AWDLInterface::handleOpen(IOService *client, IOOptionBits options, void *argument)
{
    const bool opened = IO80211AWDLProtocol::handleOpen(client, options, argument);
    noteClientEvent("open", client, opened ? 1 : 0, false);
    return opened;
}

void AWDLInterface::handleClose(IOService *client, IOOptionBits options)
{
    noteClientEvent("close", client, long(options), true);
    IO80211AWDLProtocol::handleClose(client, options);
}

#if __IO80211_TARGET == __MAC_15_2
IOReturn AWDLInterface::prepareBSDInterface(struct __ifnet *interface, unsigned int flags)
{
    const IOReturn result = IO80211AWDLProtocol::prepareBSDInterface(interface, flags);
    noteClientEvent("prepare-bsd", nullptr, long(result), false);
    return result;
}

void AWDLInterface::finalizeBSDInterface(struct __ifnet *interface, unsigned int flags)
{
    noteClientEvent("finalize-bsd", nullptr, long(flags), true);
    IO80211AWDLProtocol::finalizeBSDInterface(interface, flags);
}
#endif

void AWDLInterface::stop(IOService *provider)
{
    const bool started = nativeStarted;
    if (stopAckTimer != nullptr)
        stopAckTimer->cancelTimeout();
    if (steerTimer != nullptr)
        steerTimer->cancelTimeout();
    destroyCompanion();
    nativeStarted = false;
    releaseNetworkResources();
    if (started)
        IO80211AWDLProtocol::stop(provider);
}

void AWDLInterface::free()
{
    if (nativeStarted)
        stop(getProvider());
    else
    {
        destroyCompanion();
        releaseNetworkResources();
    }
    if (transmitFrames)
    {
        IOFree(transmitFrames, transmitFramesBytes);
        transmitFrames = nullptr;
        transmitFramesBytes = 0;
    }
    if (parkedFrames)
    {
        IOFree(parkedFrames, sizeof(TransmitFrame) * parkedFrameCount);
        parkedFrames = nullptr;
        parkedQueued = 0;
        parkedUsed = parkedPeerCount = 0;
    }
    if (configurationLock)
    {
        IOLockFree(configurationLock);
        configurationLock = nullptr;
    }
    if (stopAckTimer)
    {
        stopAckTimer->cancelTimeout();
        if (IOWorkLoop *wl = stopAckTimer->getWorkLoop())
            wl->removeEventSource(stopAckTimer);
        stopAckTimer->release();
        stopAckTimer = nullptr;
    }
    if (steerTimer)
    {
        steerTimer->cancelTimeout();
        if (IOWorkLoop *wl = steerTimer->getWorkLoop())
            wl->removeEventSource(steerTimer);
        steerTimer->release();
        steerTimer = nullptr;
    }
    IO80211AWDLProtocol::free();
}

IOReturn AWDLInterface::initializeNetwork(IO80211Controller *controller, IOWorkLoop *workLoop,
                                             const ether_addr &address)
{
    auto stage = [this, controller](const char *name)
    {
        ITL_DIAG(setProperty("AWDLNetworkStage", name));
        ITL_DIAG(controller->setProperty("AWDLNetworkStage", name));
    };
    auto fail = [this, controller](IOReturn result)
    {
        stop(controller);
        return result;
    };
    if (controller == nullptr || workLoop == nullptr)
        return kIOReturnBadArgument;
    if (nativeStarted)
        return kIOReturnBadArgument;
    if (!ensureConfigurationLock())
        return kIOReturnNoMemory;
    static_assert(sizeof(address) == sizeof(localFrameAddress), "native AWDL address size");
    memcpy(localFrameAddress, &address, sizeof(localFrameAddress));
    int dataCopyArgument = 0;
    dataCopyProbeEnabled =
        PE_parse_boot_argn("-awdldatacopy", &dataCopyArgument, sizeof(dataCopyArgument));
    // -awdlcoexdata (normal Wi-Fi alongside the listener) also needs delivery, transmit and
    // queues enabled.
    const bool coexData = featureEnabled("-awdlcoexdata");
    dataDeliverEnabled = coexData || PE_parse_boot_argn("-awdldatarx", &dataCopyArgument,
                                                        sizeof(dataCopyArgument));
    {
        int stopAckArg = 0;
        stopAckEnabled = PE_parse_boot_argn("itlawdlstopack", &stopAckArg, sizeof(stopAckArg))
            && stopAckArg != 0;
    }
    {
        int steerArg = 1;
        if (PE_parse_boot_argn("itlawdlsteerkip", &steerArg, sizeof(steerArg)) && steerArg == 0)
            steerKeepAliveEnabled = false;
    }
    // Copy counters belong to the -awdldatacopy probe; shown as zero without it, they resemble a
    // failure beside working delivery (#7). Nothing ever set AWDLTransportReady true, so it is
    // no longer published; AWDLDataDelivered and TX counters show the real state.
    if (dataCopyProbeEnabled)
    {
        const AirportU32Property props6[] = {
        {"AWDLDataCopyAttempts", uint64_t(0)},
        {"AWDLDataCopySuccess", uint64_t(0)}
        };
        publishAirportU32(this, props6, nitems(props6));
    }
    ITL_DIAG(setProperty("AWDLConfigurationMode", "requested-only"));
    stage("starting");
    if (!IO80211AWDLProtocol::start(controller))
    {
        stage("native-start-failed");
        return kIOReturnError;
    }
    nativeStarted = true;
    queueWorkLoop = workLoop;
    queueWorkLoop->retain();
    // One-shot source for the teardown answer. Created here because this is where the interface's
    // work loop becomes known; the callback runs there, which is the context
    // processUnicastAfStatus has to be called from.
    if (stopAckTimer == nullptr)
    {
        stopAckTimer = IOTimerEventSource::timerEventSource(this, itlAwdlStopAckFire);
        if (stopAckTimer == nullptr)
        {
            stage("stop-ack-timer-alloc-failed");
        }
        else if (workLoop->addEventSource(stopAckTimer) != kIOReturnSuccess)
        {
            stopAckTimer->release();
            stopAckTimer = nullptr;
            stage("stop-ack-timer-add-failed");
        }
    }
    if (steerTimer == nullptr)
    {
        steerTimer = IOTimerEventSource::timerEventSource(this, itlAwdlSteerFire);
        if (steerTimer == nullptr || workLoop->addEventSource(steerTimer) != kIOReturnSuccess)
        {
            if (steerTimer != nullptr)
            {
                steerTimer->release();
                steerTimer = nullptr;
            }
            stage("steer-timer-add-failed");
        }
        else
        {
            steerTimer->setTimeoutUS(1000000);
        }
    }

    stage("allocating-pools");
    // iface162: the TX pool must outlast macOS's own awdl0 queue. The flowswitch copies each
    // outgoing packet into this pool before FQ-CoDel queueing (672 packets allowed), with
    // submission and completion queues add 64 each. The bring-up size (128 requested, 896 after
    // Skywalk's rounding) ran dry at peak queue load; the flowswitch then dropped the batch
    // (ENOMEM). If FQ-CoDel had not also flow-controlled that flow, QUIC's link remained
    // flow-controlled with nothing to release it: the persistent stalls of 2026-11-10 at 15:32,
    // 15:42, 16:41 and 17:33 each started within 60 ms of "skc.kmd.itlwm-awdl-tx: failed to
    // allocate slab". Override with awdltxpool=N (896 to 8192) overrides the test default. The
    // RX pool keeps its bring-up size.
    uint32_t txPoolPackets = 2048;
    int requestedPool = 0;
    if (PE_parse_boot_argn("awdltxpool", &requestedPool, sizeof(requestedPool)) &&
        requestedPool >= 896 && requestedPool <= 8192)
        txPoolPackets = uint32_t(requestedPool);
    const IOSkywalkPacketBufferPool::PoolOptions txOptions = {
        txPoolPackets, txPoolPackets, kItlAWDLPacketBufferSize, 1, 4096, 0, 0};
    // #155 point 2: 128 packets ran the receive pool dry on the camera's IDR burst (ItlwmLLWRxFailed 108,
    // and the flowswitch then dropped the batch). 1024 covers a key frame's worth of 1415-byte MPDUs plus
    // the A-MSDUs split out of them; the submission and completion queues double with it.
    constexpr uint32_t rxPoolPackets = 1024;
    const IOSkywalkPacketBufferPool::PoolOptions options = {
        rxPoolPackets, rxPoolPackets, kItlAWDLPacketBufferSize, 1, 4096, 0, 0};
    // Pool type: IOSkywalkFamily maps 0 to KBIF_QUANTUM and 2 to KBIF_BUFFER_ON_DEMAND. On Sequoia
    // (XNU 11417) and Sonoma, a quantum pool receives quantum metadata, which nx_check_pp rejects
    // for a network interface (EINVAL from kern_nexus_controller_alloc_net_provider_instance), so
    // awdl0 never attached
    // (#7, #13, #16; found by #19 on 15.6). 1 selects a packet pool, as Apple's drivers use. Tahoe
    // keeps the 0 used by every Tahoe test. awdlpooltype=0..2 overrides it for tests.
#if __IO80211_TARGET == __MAC_15_2 || __IO80211_TARGET == __MAC_14_4
    UInt32 poolType = 1;
#else
    UInt32 poolType = 0;
#endif
    int requestedPoolType = -1;
    if (PE_parse_boot_argn("awdlpooltype", &requestedPoolType, sizeof(requestedPoolType)) &&
        requestedPoolType >= 0 && requestedPoolType <= 2)
        poolType = UInt32(requestedPoolType);
    ITL_DIAG(setProperty("AWDLPoolType", poolType, 32));
    txPool = IOSkywalkPacketBufferPool::withName("itlwm-awdl-tx", this, poolType, &txOptions);
    rxPool = IOSkywalkPacketBufferPool::withName("itlwm-awdl-rx", this, poolType, &options);
    ITL_DIAG(setProperty("AWDLTxPoolPackets", txPoolPackets, 32));
    if (!txPool || !rxPool)
        return fail(kIOReturnNoMemory);

    stage("allocating-queues");
    packetQueues[0] = itlMakeTxSubmission(txPool, 64, 0, this, rejectTransmit, nullptr, 0);
    packetQueues[1] = itlMakeTxCompletion(txPool, 64, 0, this, nullptr, nullptr, 0);
    packetQueues[2] = itlMakeRxSubmission(rxPool, 128, 1, 0, this, deferReceive, nullptr, 0);
    packetQueues[3] = itlMakeRxCompletion(rxPool, 128, 0, this, nullptr, nullptr, 0);
    for (size_t qi = 0; qi < 4; ++qi)
        if (packetQueues[qi] == nullptr)
            return fail(kIOReturnNoMemory);

    stage("adding-queues");
    for (size_t qi = 0; qi < 4; ++qi)
    {
        IOReturn result = queueWorkLoop->addEventSource(packetQueues[qi]);
        if (result != kIOReturnSuccess)
            return fail(result);
        ++addedQueues;
    }

    int poolProbe = 0;
    if (PE_parse_boot_argn("-awdlpoolprobe", &poolProbe, sizeof(poolProbe)))
    {
        auto probe =
            [this](IOSkywalkPacketBufferPool *nativePool, IOEventSource *queue, const char *key)
        {
            auto *pool = reinterpret_cast<SkyPoolView *>(nativePool);
            SkyPacketView *packet = nullptr;
            const IOReturn allocation = pool->allocatePacket(1, &packet, 1);
            ITL_DIAG(setProperty(key, allocation, 32));
            if (allocation != kIOReturnSuccess || !packet)
                return;
            const IOReturn prepared = packet->prepareWithQueue(queue, 0, 0);
            const UInt32 count = packet->getPacketBufferCount();
            const UInt32 initialLength = packet->getDataLength();
            const IOReturn set = prepared == kIOReturnSuccess && count == 1
                                     ? packet->setDataLength(56)
                                     : kIOReturnUnsupported;
            const UInt32 length = packet->getDataLength();
            bool copied = false;
            if (prepared == kIOReturnSuccess && count == 1 && set == kIOReturnSuccess &&
                length == 56)
            {
                auto *bytes = reinterpret_cast<uint8_t *>(packet->getDataVirtualAddress());
                if (bytes)
                {
                    // Offline test vector only; never enqueue these bytes.
                    const uint8_t ip[40] = {0x60};
                    size_t written = 0;
                    AWDL::IPv6PayloadView view;
                    copied =
                        AWDL::buildIPv6DataPayload(ip, sizeof(ip), 0x1234, bytes, 56,
                                                      &written) == AWDL::BuildResult::Ready &&
                        written == 56 &&
                        AWDL::parseIPv6DataPayload(bytes, written, &view) ==
                            AWDL::ParseResult::Valid &&
                        view.sequence == 0x1234 && view.length == sizeof(ip) &&
                        !memcmp(view.bytes, ip, sizeof(ip));
                    bzero(bytes, 56);
                }
            }
            const IOReturn reset = packet->setDataLength(0);
            const IOReturn completed = packet->completeWithQueue(queue, 0, 0);
            pool->deallocatePacket(packet);
            auto *details = OSDictionary::withCapacity(10);
            if (details)
            {
                auto add = [details](const char *name, UInt32 value)
                {
                    if (auto *number = OSNumber::withNumber(value, 32))
                    {
                        details->setObject(name, number);
                        number->release();
                    }
                };
                const struct
                {
                    const char *name;
                    UInt32 value;
                } fields[] = {
                    {"allocation", UInt32(allocation)},
                    {"prepareStatus", UInt32(prepared)},
                    {"completeStatus", UInt32(completed)},
                    {"buffers", count},
                    {"initialLength", initialLength},
                    {"setStatus", UInt32(set)},
                    {"length", length},
                    {"resetStatus", UInt32(reset)},
                    {"returnCalled", 1},
                    {"payloadRoundtrip", copied ? 1u : 0u},
                };
                for (const auto &field : fields)
                    add(field.name, field.value);
                ITL_DIAG(setProperty(nativePool == txPool ? "AWDLTxPoolDetails" : "AWDLRxPoolDetails",
                            details));
                details->release();
            }
            const bool ok = prepared == kIOReturnSuccess && completed == kIOReturnSuccess &&
                            count == 1 && initialLength == 0 && set == kIOReturnSuccess &&
                            length == 56 && copied && reset == kIOReturnSuccess;
            ITL_DIAG(setProperty(key, ok ? "lease-roundtrip-ok" : "lease-check-failed"));
            const AirportU32Property props7[] = {
            {"AWDLPoolProbeBufferCount", count},
            {"AWDLPoolProbeLength", length}
            };
            publishAirportU32(this, props7, nitems(props7));
        };
        probe(txPool, packetQueues[0], "AWDLTxPoolProbe");
        probe(rxPool, packetQueues[2], "AWDLRxPoolProbe");
    }

    IOSkywalkEthernetInterface::RegistrationInfo info = {};
    if (!initRegistrationInfo(&info, 1, sizeof(info)))
        return fail(kIOReturnBadArgument);
    // Offsets come from the 25G241 native AWDL registration path. The framework
    // copies this metadata; the name points to a static kext string.
    auto put32 = [&info](size_t offset, UInt32 value)
    { memcpy(info.bytes + offset, &value, sizeof(value)); };
    const struct
    {
        size_t offset;
        UInt32 value;
    } earlyReg[] = {{0x0c, 3}, {0x14, 2}, {0x24, 0x80}, {0x28, 0x80}};
    for (const auto &entry : earlyReg)
        put32(entry.offset, entry.value);
    const char *prefix = "awdl";
    memcpy(info.bytes + 0x30, &prefix, sizeof(prefix));
    put32(0x38, 0);
    const UInt16 headroom = 0x40;
    memcpy(info.bytes + 0x3c, &headroom, sizeof(headroom));
    const struct
    {
        size_t offset;
        UInt32 value;
    } lateReg[] = {{0x40, 4}, {0x48, 1428}, {0x4c, 1428}};
    for (const auto &entry : lateReg)
        put32(entry.offset, entry.value);
    memcpy(info.bytes + 0x108, &address, sizeof(address));
    IOSkywalkPacketQueue *queues[4];
    for (UInt32 i = 0; i < 4; ++i)
        queues[i] = reinterpret_cast<IOSkywalkPacketQueue *>(packetQueues[i]);

    stage("registering");
    registrationAttempted = true;
    IOReturn result = registerEthernetInterface(&info, queues, 4, txPool, rxPool, 0);
    if (result != kIOReturnSuccess)
    {
        stage("registration-failed");
        return fail(result);
    }
    setRunningState(false);
    noteQueueState("AWDLQueueStateAtRegistration");
    int dataTransmit = 0;
    if (PE_parse_boot_argn("-awdldatatx", &dataTransmit, sizeof(dataTransmit)) ||
        featureEnabled("-awdlcoexdata"))
    {
        // The tested set defaults to awdltxqueue=4096; an explicit value still wins.
        int requestedQueue = featureDefaults() ? 4096 : 0;
        PE_parse_boot_argn("awdltxqueue", &requestedQueue, sizeof(requestedQueue));
        if (requestedQueue >= int(transmitFrameDefault) &&
            requestedQueue <= int(transmitFrameCapacity))
            transmitFrameCount = unsigned(requestedQueue);
        // Reinitialising the same object frees the first array rather than leaking it (audit D03).
        if (transmitFrames)
        {
            IOFree(transmitFrames, transmitFramesBytes);
            transmitFrames = nullptr;
            transmitFramesBytes = 0;
        }
        transmitFrames =
            static_cast<TransmitFrame *>(IOMalloc(sizeof(TransmitFrame) * transmitFrameCount));
        if (transmitFrames)
            transmitFramesBytes = sizeof(TransmitFrame) * transmitFrameCount;
        // Reserve parking space for as many frames as the FIFO holds, up to parkedFrameMax.
        // Otherwise a held frame waits at the head as before.
        if (parkedFrames)
        {
            IOFree(parkedFrames, sizeof(TransmitFrame) * parkedFrameCount);
            parkedFrames = nullptr;
        }
        parkedQueued = parkedHead = parkedUsed = parkedPeerCount = 0;
        parkedFrameCount = min(transmitFrameCount, parkedFrameMax);
        parkedFrames =
            static_cast<TransmitFrame *>(IOMalloc(sizeof(TransmitFrame) * parkedFrameCount));
        ITL_DIAG(setProperty("AWDLTxParkFrames", parkedFrames ? parkedFrameCount : 0, 32));
        dataTransmitEnabled = transmitFrames != nullptr;
        ITL_DIAG(setProperty("AWDLTxQueueFrames", transmitFrameCount, 32));
    }
    int queueEnable = 0;
    if (PE_parse_boot_argn("-awdlqueueenable", &queueEnable, sizeof(queueEnable)) ||
        featureEnabled("-awdlcoexdata"))
    {
        for (size_t qi = 0; qi < 4; ++qi)
            packetQueues[qi]->enable();
        noteQueueState("AWDLQueueStateAfterEnable");
    }
    stage("registered");
    registerService();
    return kIOReturnSuccess;
}
#endif

IO80211VirtualInterface *AirportItlwm::createVirtualInterface(ether_addr *address, UInt role)
{
    // Sidecar's low-latency companion. Native creates this from AWDL with
    // role 9, type 2 and the BSD name "llw"; the generic IO80211 virtual
    // interface path handles the rest of the registration.
    if (role == 9)
    {
        if (address == nullptr)
            return nullptr;
        AWDLInterface *interface = new AWDLInterface;
        if (interface == nullptr)
        {
            ITL_DIAG(setProperty("LLWFactoryStage", "allocation-failed"));
            return nullptr;
        }
        if (!interface->init(this, address, role, "llw"))
        {
            ITL_DIAG(setProperty("LLWFactoryStage", "initialization-failed"));
            interface->release();
            return nullptr;
        }
        ITL_DIAG(setProperty("LLWFactoryStage", "initialized"));
        return interface;
    }
#if defined(AWDL_NATIVE)
    if (awdlInterfaceTest && role == APPLE80211_VIF_AWDL)
    {
        ITL_DIAG(setProperty("AWDLFactoryStage", "entered"));
        if (!address)
            return nullptr;
        AWDLInterface *interface = new AWDLInterface;
        if (!interface)
        {
            ITL_DIAG(setProperty("AWDLFactoryStage", "allocation-failed"));
            return nullptr;
        }
        if (!interface->init(this, address, role, "awdl"))
        {
            ITL_DIAG(setProperty("AWDLFactoryStage", "initialization-failed"));
            interface->release();
            return nullptr;
        }
        if (featureEnabled("-awdlnativeup"))
            interface->acceptNativeRequests();
        ITL_DIAG(interface->setProperty("AWDLInterfaceBuild", AWDL_BUILD_TAG));
        ITL_DIAG(setProperty("AWDLFactoryStage", "initialized"));
        return interface;
    }
#endif
    return super::createVirtualInterface(address, role);
}

void AirportItlwm::observeAWDLDataFrame(const uint8_t *frame, size_t length)
{
#if defined(AWDL_NATIVE)
    if (!awdlInterfaceTest || !_fWorkloop || !_fWorkloop->inGate() ||
        !awdlManagementInputEnabled || !fAWDLInterface)
        return;
    auto *interface = static_cast<AWDLInterface *>(fAWDLInterface);
    interface->retain();
    ++awdlManagementActive;
    interface->observeDataFrame(frame, length);
    interface->release();
    if (!--awdlManagementActive)
        _fWorkloop->commandWakeup(&awdlManagementActive);
#endif
}

#if defined(AWDL_NATIVE)
void recordDataFrameObservation(IOEthernetController *owner, const uint8_t *frame, size_t length)
{
    if (auto *controller = OSDynamicCast(AirportItlwm, owner))
        controller->observeAWDLDataFrame(frame, length);
}
#endif

IOReturn AirportItlwm::receiveAWDLActionFrame(mbuf_t packet, size_t frameLength, uint32_t channel,
                                              int32_t rssi)
{
#if defined(AWDL_NATIVE)
    // HAL and native control share _fWorkloop; deliver only inside its gate.
    // Stop blocks new handoffs and drains this counter before native teardown.
    // This monitor-specific path receives a normalized span that excludes four FCS
    // bytes; the borrowed Intel packet still contains them.
    if (!awdlInterfaceTest)
        return kIOReturnNotReady;
    if (!_fWorkloop || !_fWorkloop->inGate())
        return kIOReturnNotReady;
    if (!awdlManagementInputEnabled || !fAWDLInterface)
        return kIOReturnNotReady;
    if (!packet || mbuf_next(packet) || frameLength > mbuf_len(packet) ||
        mbuf_len(packet) - frameLength != 4)
        return kIOReturnNotReady;
    auto *interface = static_cast<AWDLInterface *>(fAWDLInterface);
    interface->retain();
    ++awdlManagementActive;
    // -itlawdlafack: a frame from the peer that owes us an answer to a unicast MI is that answer,
    // so report it before the frame itself reaches io80211 (address 2 is the transmitter).
    interface->noteUnicastMIAck(static_cast<const uint8_t *>(mbuf_data(packet)) + 10);
    const auto result = interface->receiveManagementFrame(
        this, static_cast<const uint8_t *>(mbuf_data(packet)), frameLength, channel, rssi);
    if (result != kIOReturnSuccess)
        ITL_DIAG(setProperty("AWDLManagementLastError", static_cast<uint32_t>(result), 32));
    interface->release();
    if (!--awdlManagementActive)
        _fWorkloop->commandWakeup(&awdlManagementActive);
    return result;
#else
    return kIOReturnUnsupported;
#endif
}

#if defined(AWDL_NATIVE)
IOReturn receiveAction(IOEthernetController *owner, mbuf_t packet, size_t frameLength,
                              uint32_t channel, int32_t rssi)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->receiveAWDLActionFrame(packet, frameLength, channel, rssi)
                      : kIOReturnNotReady;
}
#endif

// Sync frame kinds built: macOS MI (services, host name), PSF, or an ordinary frame in an MI
// slot when no MI was available or it failed. Counts only; frame content is never published.

// ItlIwx.cpp, -awdlframedump: retains a copy of a built sync frame (AWDLFrameDump.hpp).
extern void frameDumpTransmit(const uint8_t *frame, size_t length, uint64_t nowUS);
IOReturn AirportItlwm::buildAWDLSyncProbe(mbuf_t *packet, uint64_t nowUS)
{
#if defined(AWDL_NATIVE)
    static uint32_t awdlSyncMIBuilt, awdlSyncPSFBuilt, awdlSyncFallbackBuilt,
        awdlSyncMIWanted, awdlSyncMIMissing, awdlSyncPeerTLVsRefused, awdlSyncFailed;
    if (!packet || *packet)
        return kIOReturnBadArgument;
    if (!awdlInterfaceTest || !_fWorkloop || !_fWorkloop->inGate() ||
        !awdlManagementInputEnabled || !fAWDLInterface)
    {
        const char *reason;
        if (!awdlInterfaceTest)
            reason = "test-disabled";
        else if (!_fWorkloop)
            reason = "no-workloop";
        else if (!_fWorkloop->inGate())
            reason = "outside-gate";
        else if (!awdlManagementInputEnabled)
            reason = "controller-not-ready";
        else
            reason = "no-native-interface";
        ITL_DIAG(setProperty("AWDLSyncProbeStage", reason));
        return kIOReturnNotReady;
    }
    auto *snapshot = IONew(AWDLInterface::FrameConfiguration, 1);
    if (!snapshot)
    {
        ITL_DIAG(setProperty("AWDLSyncProbeStage", "no-memory"));
        return kIOReturnNoMemory;
    }
    auto *interface = static_cast<AWDLInterface *>(fAWDLInterface);
    interface->retain();
    // Report any unicast-MI answer recorded by the receive path. This builder runs in the work
    // loop, which is where io80211 expects to be called back from.
    interface->maybePostSyntheticUmiAck();
    interface->maybePostStopUmiAck();
    interface->postPendingUnicastMIAck();
    const auto status = interface->copyFrameConfiguration(snapshot);
    if (status != kIOReturnSuccess)
    {
        interface->release();
        ITL_DIAG(setProperty("AWDLSyncProbeStage", "snapshot-not-ready"));
        IODelete(snapshot, AWDLInterface::FrameConfiguration, 1);
        return status;
    }
    // Read the radio schedule once per frame so TLV 18 and TLV 4 share a snapshot and each MI is
    // counted once. Slots that cannot be encoded fall back to the fixed schedule in both TLVs,
    // never just one.
    {
        const uint64_t nowUS = uptimeMicroseconds();
        const bool rtgLive = itlAwdlRtgActive(nowUS);
        ITL_DIAG(setProperty("AWDLRealTimeMode", rtgLive ? "TRUE" : "FALSE"));
        // Occupancy of the schedule being built right now, not a running total.
        ITL_DIAG(setProperty("AWDLRealTimeSlots", rtgLive ? 1 : 0, 32));
        ITL_DIAG(setProperty("AWDLRtgSlotWrites", awdlSchedRtgSlots, 32));
    }
    uint8_t execSlots[16];
    bool exec = executePlan(execSlots);
    if (exec && !AWDL::encodableSchedule(execSlots))
        exec = false;
    const uint8_t *execPlan = exec ? execSlots : nullptr;
    // Alternate the peer manager's service-bearing MI with sync-only PSF frames.
    // If anything goes wrong with the MI, the frame remains ordinary.
    // A unicast MI requested by macOS is sent first, to its peer, and does not consume the MI turn.
    uint8_t umiPeer[6] = {};
    size_t umiLength = 0;
    if (!awdlUmiPending)
        interface->reofferUnicastMI(nowUS);
    const bool isUMI = awdlUmiPending && awdlUmiGo &&
                       interface->takeUnicastMI(snapshot->staticTLVs, sizeof(snapshot->staticTLVs),
                                                &umiLength, umiPeer, nowUS, execPlan);
    const bool wantMI = !isUMI && (awdlForceMI || (awdlProbeSequence & 1)); // forced MI
    size_t miLength = isUMI ? umiLength : 0;
    const bool isMI = isUMI || (wantMI && interface->copyMasterIndication(
                                              snapshot->staticTLVs, sizeof(snapshot->staticTLVs),
                                              &miLength, execPlan));
    const bool isPSF = !isMI && !wantMI && interface->hasMasterIndication();
    if (isMI)
    {
        snapshot->templateLength = miLength;
        if (!isUMI)
            itlSvcNoteMiBuilt();
    }
    if (wantMI)
    {
        ++awdlSyncMIWanted;
        if (!isMI)
            ++awdlSyncMIMissing;
    }
    ITL_DIAG(setProperty("AWDLSyncProbeTemplateLength", snapshot->templateLength, 32));
    ITL_DIAG(setProperty("AWDLSyncProbeStage", "snapshot-copied"));
    ITL_DIAG(setProperty("AWDLRequestedTimingPresent", snapshot->hasRequestedTiming));
    const AirportU32Property props8[] = {
    {"AWDLRequestedAWLength", snapshot->parameters.availability_window_length},
    {"AWDLRequestedAWPeriod", snapshot->parameters.availability_window_period}
    };
    publishAirportU32(this, props8, nitems(props8));
    // The 24th byte of AWDL_SYNC_PARAMS (see apple80211_ioctl.h): published for observation;
    // nothing acts on it.
    ITL_DIAG(setProperty("AWDLRequestedNonElectionMaster", snapshot->parameters.non_election_master, 32));
    // Reject conflicting native channel-sequence TLVs instead of claiming
    // the requested sequence was applied in this fixed-channel test.
    bool valid = true;
    for (size_t off = 0; off < snapshot->templateLength;)
    {
        if (snapshot->templateLength - off < 3)
        {
            valid = false;
            break;
        }
        const size_t count = AWDL::read16(snapshot->staticTLVs + off + 1);
        if (count > snapshot->templateLength - off - 3 ||
            (!isMI && snapshot->staticTLVs[off] == 18))
        {
            valid = false;
            break;
        }
        off += 3 + count;
    }
    // Our metric and counter feed the driver's election; its result and clock follow.
    {
        uint32_t selfMetric = 0, selfCounter = 0;
        if (valid && AWDL::templateSelfElection(snapshot->staticTLVs, snapshot->templateLength,
                                                   &selfMetric, &selfCounter))
        {
            awdlSelfMetric = selfMetric;
            awdlSelfCounter = selfCounter;
            awdlSelfKnown = 1;
        }
        uint32_t electionId = 0;
        if (valid && AWDL::templateSelfElectionId(snapshot->staticTLVs, snapshot->templateLength,
                                                     &electionId))
        {
            awdlSelfElectionId = electionId;
            awdlSelfElectionIdKnown = 1;
        }
    }
    AWDL::ElectionAdvert electAdvert{};
    AWDL::Clock electClock = AWDL::ownClock();
    const bool elect = clockState(&electAdvert, &electClock);
    if (valid && !isMI && awdlExtendFrames &&
        !AWDL::extendWithPeerTLVs(
            snapshot->staticTLVs, &snapshot->templateLength, sizeof(snapshot->staticTLVs),
            snapshot->address, uint8_t(fixedChannelNumber()), uint8_t(classifyChannel()),
            isTwoStream(), exec ? execSlots : nullptr, elect ? &electAdvert : nullptr))
    {
        ITL_DIAG(setProperty("AWDLPeerTLVs", "not-added"));
        ++awdlSyncPeerTLVsRefused;
    }
    uint8_t sync[73];
    size_t syncLength = 0;
    const uint8_t fixedChannel = uint8_t(fixedChannelNumber());
    // Sync parameter flags: 0x1800, as every Apple device sends (2026-11-27/28 dumps: both iPhone
    // and a real Mac used 0x1800, ours 0x1000). macOS's IO80211 parser ignores this word
    // (parseAwdlSyncParamsTlv), so any effect lies in the peer's firmware; the meaning of bit
    // 0x0800 is unknown.
    constexpr uint16_t kSyncFlags = 0x1800;
    AWDL::SyncPrefix settings = {
        fixedChannel, fixedChannel, 0, 0, 16, 110, kSyncFlags, 16, 16, 0, 3, 3, 3, 3, {}};
    memcpy(settings.master, elect ? electAdvert.master : snapshot->address, 6);
    // The elected clock (the master's, or our own epoch-0 clock as before).
    uint64_t clockEpochUS = 0;
    uint16_t clockInitialAW = 0;
    if (elect)
        AWDL::clockEpoch(electClock, nowUS, &clockEpochUS, &clockInitialAW);
    // TLV 18 must announce the same entry count as the peer's own table. macOS reports
    // "Mismatching channel sequence slots with peer" and reshuffles the plan every cycle
    // while the two counts differ, and each reshuffle is a window the peer's RTG action
    // frame cannot be heard in. The count comes from the peer's table (0 = not heard yet,
    // keep the 16-entry form). -awdlschedadaptslots=0 pins the old fixed count.
    static int adaptSlots = -1;
    if (adaptSlots < 0)
    {
        int off = 0;
        adaptSlots = PE_parse_boot_argn("-awdlschedadaptslots", &off, sizeof(off)) && off == 0 ? 0 : 1;
    }
    const unsigned peerSlots = awdlPeerSlotAnnounced;
    const unsigned slotCount =
        (adaptSlots && peerSlots >= 1 && peerSlots <= 16) ? peerSlots : 16u;
    const auto schedule =
        AWDL::buildLocalFixedSchedule(settings, clockEpochUS, nowUS, clockInitialAW, sync,
                                         sizeof(sync), &syncLength, exec ? execSlots : nullptr,
                                         slotCount);
    ITL_DIAG(setProperty("AWDLPeerSlotAnnounced", slotCount, 32));
    mbuf_t result = nullptr;
    // Every frame failure has its own stage and return code, so one snapshot identifies it.
    IOReturn error = kIOReturnBadArgument;
    const char *stage = "frame-rejected";
    if (!valid)
        stage = "template-invalid";
    else if (schedule != AWDL::BuildResult::Ready)
    {
        stage = "schedule-rejected";
        error = kIOReturnUnsupported;
    }
    if (valid && schedule == AWDL::BuildResult::Ready)
    {
        // A fresh getcluster allocation yields a plain mbuf without M_PKTHDR.
        // The packet allocator provides both the header and a 2 KB cluster.
        if (mbuf_getpacket(MBUF_DONTWAIT, &result) || !result)
        {
            error = kIOReturnNoMemory;
            stage = "no-memory";
        }
        else
        {
            error = kIOReturnError;
            AWDL::LocalFrame frame = {{},
                                         {255, 255, 255, 255, 255, 255},
                                         uint8_t(isPSF ? 0 : 3),
                                         uint16_t(awdlProbeSequence & 4095),
                                         uint32_t(nowUS),
                                         uint32_t(nowUS),
                                         sync,
                                         syncLength,
                                         snapshot->staticTLVs,
                                         snapshot->templateLength};
            memcpy(frame.source, snapshot->address, 6);
            if (isUMI)
                memcpy(frame.receiver, umiPeer, 6);
            size_t length = 0;
            if (AWDL::buildLocalFrame(frame, static_cast<uint8_t *>(mbuf_data(result)),
                                         mbuf_maxlen(result),
                                         &length) == AWDL::BuildResult::Ready)
            {
                mbuf_setlen(result, length);
                mbuf_pkthdr_setlen(result, length);
                *packet = result;
                error = kIOReturnSuccess;
                frameDumpTransmit(static_cast<const uint8_t *>(mbuf_data(result)), length, nowUS);
                // A unicast MI does not consume an MI/PSF alternation turn (its sequence number is
                // still fresh).
                awdlProbeSequence = uint16_t((awdlProbeSequence + (isUMI ? 2 : 1)) & 4095);
                if (isUMI)
                    interface->noteUnicastMISent();
                ITL_DIAG(setProperty("AWDLSyncProbeFrameLength", length, 32));
            }
            else
                mbuf_freem(result);
        }
    }
    IODelete(snapshot, AWDLInterface::FrameConfiguration, 1);
    interface->release();
    // A failed frame still advances the sequence, so a failing MI does not pin the alternation.
    if (error != kIOReturnSuccess)
        awdlProbeSequence = uint16_t((awdlProbeSequence + 1) & 4095);
    ITL_DIAG(setProperty("AWDLSyncProbeStage", error == kIOReturnSuccess ? "frame-built" : stage));
    awdlLastBuildMI = error == kIOReturnSuccess && isMI && !isUMI;
    if (error == kIOReturnSuccess)
    {
        if (isMI)
            ++awdlSyncMIBuilt;
        else if (isPSF)
            ++awdlSyncPSFBuilt;
        else
            ++awdlSyncFallbackBuilt;
    }
    else
    {
        ++awdlSyncFailed;
    }
    const uint32_t syncTotal =
        awdlSyncMIBuilt + awdlSyncPSFBuilt + awdlSyncFallbackBuilt + awdlSyncFailed;
    if (syncTotal <= 4 || !(syncTotal % 16))
    {
        const struct
        {
            const char *key;
            uint32_t value;
        } counters[] = {
            {"AWDLSyncMIBuilt", awdlSyncMIBuilt},
            {"AWDLSyncPSFBuilt", awdlSyncPSFBuilt},
            {"AWDLSyncFallbackBuilt", awdlSyncFallbackBuilt},
            {"AWDLSyncMIWanted", awdlSyncMIWanted},
            {"AWDLSyncMIMissing", awdlSyncMIMissing},
            {"AWDLSyncPeerTLVsRefused", awdlSyncPeerTLVsRefused},
            {"AWDLSyncFailed", awdlSyncFailed},
        };
        for (const auto &entry : counters)
            ITL_DIAG(setProperty(entry.key, entry.value, 32));
    }
    return error;
#else
    return kIOReturnUnsupported;
#endif
}

#if defined(AWDL_NATIVE)
// Runs under the shared gate; the caller's sender consumes the packet.
IOReturn buildTransmit(IOEthernetController *owner, mbuf_t *packet)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->buildAWDLTransmit(packet) : kIOReturnNotReady;
}

IOReturn buildTransmit(IOEthernetController *owner, mbuf_t *packet,
                              const uint8_t *holdPayloadFor)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->buildAWDLTransmit(packet, holdPayloadFor) : kIOReturnNotReady;
}

IOReturn buildTransmit(IOEthernetController *owner, mbuf_t *packet,
                              const uint8_t *holdPayloadFor, bool holdEverySize)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->buildAWDLTransmit(packet, holdPayloadFor, holdEverySize)
                      : kIOReturnNotReady;
}

// -awdlschedsecond: as above, and during a second-channel visit only `pass` peers' unicast data
// is sent.
IOReturn buildTransmit(IOEthernetController *owner, mbuf_t *packet,
                              const uint8_t *holdPayloadFor, bool holdEverySize,
                              const AWDL::TxPassList *pass)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->buildAWDLTransmit(packet, holdPayloadFor, holdEverySize, pass)
                      : kIOReturnNotReady;
}

// -awdlmultipeer: as above, and further slots in holdList park frames like the slot 0 peer.
IOReturn buildTransmit(IOEthernetController *owner, mbuf_t *packet,
                              const uint8_t *holdPayloadFor, bool holdEverySize,
                              const AWDL::TxPassList *pass, const AWDL::TxPassList *holdList)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->buildAWDLTransmit(packet, holdPayloadFor, holdEverySize, pass,
                                                      holdList)
                      : kIOReturnNotReady;
}

unsigned sendHeldShortFrame(IOEthernetController *owner)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->heldShortAWDLTransmit() : 0;
}

unsigned sendQueuedFrame(IOEthernetController *owner)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->queuedAWDLTransmit() : 0;
}

bool transmitServiceFrame(IOEthernetController *owner)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller && controller->serviceAWDLTransmit();
}

IOReturn AirportItlwm::buildAWDLTransmit(mbuf_t *packet, const uint8_t *holdPayloadFor,
                                         bool holdEverySize, const AWDL::TxPassList *pass,
                                         const AWDL::TxPassList *holdList)
{
    if (!packet || *packet)
        return kIOReturnNotReady;
    if (!_fWorkloop || !_fWorkloop->inGate())
        return kIOReturnNotReady;
    if (!awdlManagementInputEnabled || !fAWDLInterface)
        return kIOReturnNotReady;
    mbuf_t result = nullptr;
    if (mbuf_getpacket(MBUF_DONTWAIT, &result) || !result)
        return kIOReturnNoMemory;
    size_t length = 0;
    auto *interface = static_cast<AWDLInterface *>(fAWDLInterface);
    interface->retain();
    const bool ready =
        interface->popTransmit(static_cast<uint8_t *>(mbuf_data(result)), mbuf_maxlen(result),
                               &length, holdPayloadFor, holdEverySize, pass, holdList);
    interface->release();
    if (!ready)
    {
        mbuf_freem(result);
        return kIOReturnNotFound;
    }
    mbuf_setlen(result, length);
    mbuf_pkthdr_setlen(result, length);
    *packet = result;
    return kIOReturnSuccess;
}

IOReturn buildTransmitFor(IOEthernetController *owner, mbuf_t *packet,
                                 const uint8_t *destination, size_t maxLength)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->buildAWDLTransmitFor(packet, destination, maxLength)
                      : kIOReturnNotReady;
}

IOReturn AirportItlwm::buildAWDLTransmitFor(mbuf_t *packet, const uint8_t *destination,
                                            size_t maxLength)
{
    if (!packet || *packet || !destination)
        return kIOReturnNotReady;
    if (!_fWorkloop || !_fWorkloop->inGate())
        return kIOReturnNotReady;
    if (!awdlManagementInputEnabled || !fAWDLInterface)
        return kIOReturnNotReady;
    mbuf_t result = nullptr;
    if (mbuf_getpacket(MBUF_DONTWAIT, &result) || !result)
        return kIOReturnNoMemory;
    size_t length = 0;
    auto *interface = static_cast<AWDLInterface *>(fAWDLInterface);
    interface->retain();
    const bool ready =
        interface->popTransmitFor(static_cast<uint8_t *>(mbuf_data(result)), mbuf_maxlen(result),
                                  &length, destination, maxLength);
    interface->release();
    if (!ready)
    {
        mbuf_freem(result);
        return kIOReturnNotFound;
    }
    mbuf_setlen(result, length);
    mbuf_pkthdr_setlen(result, length);
    *packet = result;
    return kIOReturnSuccess;
}

// Number of frames macOS queued on awdl0 that the driver has not taken, for diagnostics only.
unsigned AirportItlwm::queuedAWDLTransmit()
{
    if (!_fWorkloop || !_fWorkloop->inGate() || !awdlManagementInputEnabled || !fAWDLInterface)
        return 0;
    return static_cast<AWDLInterface *>(fAWDLInterface)->queuedTransmit();
}

unsigned AirportItlwm::heldShortAWDLTransmit()
{
    if (!_fWorkloop || !_fWorkloop->inGate() || !awdlManagementInputEnabled || !fAWDLInterface)
        return 0;
    return static_cast<AWDLInterface *>(fAWDLInterface)->heldShortTransmit();
}

bool AirportItlwm::serviceAWDLTransmit()
{
    if (!_fWorkloop || !_fWorkloop->inGate())
        return false;
    if (!awdlManagementInputEnabled || !fAWDLInterface)
        return false;
    auto *interface = static_cast<AWDLInterface *>(fAWDLInterface);
    interface->retain();
    const bool pending = interface->serviceTransmit();
    interface->release();
    return pending;
}

IOReturn buildSyncProbe(IOEthernetController *owner, mbuf_t *packet, uint64_t nowUS)
{
    auto *controller = OSDynamicCast(AirportItlwm, owner);
    return controller ? controller->buildAWDLSyncProbe(packet, nowUS) : kIOReturnNotReady;
}
#endif

void AirportItlwm::teardownAWDLInterface()
{
    if (fAWDLInterface)
    {
        // terminate() requires the live native controller context and calls our
        // stop() while dismantling the published service. Do not stop it beforehand.
        detachVirtualInterface(fAWDLInterface, true);
#if defined(AWDL_NATIVE)
        fAWDLInterface->release();
#endif
        fAWDLInterface = nullptr;
    }
}

void AirportItlwm::releaseAll()
{
    // First, while the command gate used by power calls still exists.
    unregistPM();
    // The watchdog relies on the HAL and gate, both released below.
    if (itlAwStartTimer)
    {
        itlAwStartTimer->cancelTimeout();
        if (fWatchdogWorkLoop)
            fWatchdogWorkLoop->removeEventSource(itlAwStartTimer);
        OSSafeReleaseNULL(itlAwStartTimer);
    }
    if (watchdogTimer)
    {
        watchdogTimer->cancelTimeout();
        if (fWatchdogWorkLoop)
            fWatchdogWorkLoop->removeEventSource(watchdogTimer);
        watchdogTimer->release();
        watchdogTimer = NULL;
    }
    OSSafeReleaseNULL(fWatchdogWorkLoop);
    teardownAWDLInterface();
#ifdef AIRPORT_WCL
    if (fNetIf)
        static_cast<AirportItlwmSkywalkInterface *>(fNetIf)->stopWCL();
    OSSafeReleaseNULL(driverFaultReporter);
    OSSafeReleaseNULL(driverCoreFaultReporter);
    OSSafeReleaseNULL(driverFaultStream);
    OSSafeReleaseNULL(driverLogger);
    // Stop only successfully started pipes, while their owner workloop exists.
    if (driverSnapshotsPipeStarted)
    {
        driverSnapshotsPipe->CCPipe::stopPipe();
        driverSnapshotsPipeStarted = false;
    }
    if (driverDataPathPipeStarted)
    {
        driverDataPathPipe->CCPipe::stopPipe();
        driverDataPathPipeStarted = false;
    }
    if (driverLogPipeStarted)
    {
        driverLogPipe->CCPipe::stopPipe();
        driverLogPipeStarted = false;
    }
#endif
    OSSafeReleaseNULL(driverLogPipe);
    OSSafeReleaseNULL(driverDataPathPipe);
    OSSafeReleaseNULL(driverSnapshotsPipe);
#ifndef AIRPORT_WCL
    OSSafeReleaseNULL(driverFaultReporter);
#endif
    // After detach (stop, failStart): release the HAL's references to this controller, work loop
    // and gate, which otherwise kept the controller alive through the wrapper HAL (audit P-R02).
    if (fHalService)
    {
        fHalService->shutdown();
        fHalService->release();
        fHalService = NULL;
    }
    if (_fWorkloop)
    {
        if (_fCommandGate)
        {
            //            _fCommandGate->disable();
            _fWorkloop->removeEventSource(_fCommandGate);
            _fCommandGate->release();
            _fCommandGate = NULL;
        }
        if (scanSource)
        {
            scanSource->cancelTimeout();
            scanSource->disable();
            _fWorkloop->removeEventSource(scanSource);
            scanSource->release();
            scanSource = NULL;
        }
        _fWorkloop->release();
        _fWorkloop = NULL;
    }
}

void AirportItlwm::eventHandler(struct ieee80211com *ic, int msgCode, void *data)
{
    AirportItlwm *that = OSDynamicCast(AirportItlwm, ic->ic_ac.ac_if.controller);
    // Present in every build; the non-WCL (Sonoma) body used it unchecked (audit D04).
    if (!that)
        return;
    IO80211SkywalkInterface *interface = that->fNetIf;
    if (!interface)
        return;
#ifdef AIRPORT_WCL
    static_cast<AirportItlwmSkywalkInterface *>(interface)->handleWCLEvent(msgCode, data);
#else
    switch (msgCode)
    {
    case IEEE80211_EVT_COUNTRY_CODE_UPDATE:
        interface->postMessage(APPLE80211_M_COUNTRY_CODE_CHANGED, NULL, 0, 0);
        break;
    case IEEE80211_EVT_STA_ASSOC_DONE:
        interface->postMessage(APPLE80211_M_ASSOC_DONE, NULL, 0, 0);
        break;
    case IEEE80211_EVT_STA_DEAUTH:
        interface->postMessage(APPLE80211_M_DEAUTH_RECEIVED, NULL, 0, 0);
        break;
    default:
        break;
    }
#endif
}

// See itlAwdlStatsState.
static void itlReportAWDLData(AirportItlwm *self)
{
    if (!itlAwdlStatsState)
    {
        itlAwdlStatsState =
            kItlCleanBuild ? 1 : (itlResFlag("-awdlstats", 0x1) && kItlAwdlPmRxOff ? 2 : 1);
    }
    uint32_t rx = 0, tx = 0;
    // Supported-build audit: these offsets were checked on verified kernel + macOS pairs. Like the
    // master indication copy, it runs there, and on other builds with -awdlanybuild
    // (buildForced).
    if (itlAwdlStatsState != 2)
        return;
    if (self == nullptr || self->fAWDLInterface == nullptr)
        return;
    if (!(buildVerified() || buildForced()))
        return;
    if (!dataCounts(&rx, &tx))
        return;
    ++itlAwdlStatsCalls;
    uint32_t rxDelta = 0, txDelta = 0;
    if (itlAwdlStatsPrimed && rx >= itlAwdlStatsLastRx)
        rxDelta = rx - itlAwdlStatsLastRx;
    if (itlAwdlStatsPrimed && tx >= itlAwdlStatsLastTx)
        txDelta = tx - itlAwdlStatsLastTx;
    itlAwdlStatsPrimed = true;
    itlAwdlStatsLastRx = rx;
    itlAwdlStatsLastTx = tx;
    if (!rxDelta && !txDelta)
        return;
    // Obtain the peer manager through macOS's accessor, and only accept the right type: its vtable
    // must be IO80211AWDLPeerManager's (address point = symbol + two words). Anything else disables
    // counters permanently.
    auto *pm =
        static_cast<uint8_t *>(itlSkywalkGetPeerManager(static_cast<IO80211SkywalkInterface *>(
            static_cast<AWDLInterface *>(self->fAWDLInterface))));
    if (!pm)
    {
        ++itlAwdlStatsNoPath;
        return;
    }
    if (reinterpret_cast<uintptr_t>(pm) < 0xffffff8000000000ULL ||
        *reinterpret_cast<const uintptr_t *>(pm) !=
            reinterpret_cast<uintptr_t>(skyNativeAWDLPeerManagerVtable + 2))
    {
        ++itlAwdlStatsWrongPm;
        itlAwdlStatsState = 1;
        ITL_DIAG(self->setProperty("AWDL_DataStats",
                          "off: getPeerManager() didn't return an IO80211AWDLPeerManager"));
        return;
    }
    uint8_t *state = *reinterpret_cast<uint8_t **>(pm + 0x18);
    if (reinterpret_cast<uintptr_t>(state) < 0xffffff8000000000ULL)
    {
        ++itlAwdlStatsNoPath;
        return;
    }
    if (rxDelta)
    {
        __atomic_fetch_add(reinterpret_cast<uint32_t *>(state + kItlAwdlPmRxOff), rxDelta,
                           __ATOMIC_RELAXED);
        itlAwdlStatsAdded += rxDelta;
    }
    if (txDelta)
    {
        __atomic_fetch_add(reinterpret_cast<uint32_t *>(state + kItlAwdlPmTxOff), txDelta,
                           __ATOMIC_RELAXED);
        itlAwdlStatsAddedTx += txDelta;
    }
}

// See itlAwStartState.
static void itlAwStartFire(OSObject *owner, IOTimerEventSource *sender)
{
    auto self = OSDynamicCast(AirportItlwm, owner);
    if (self == nullptr || sender == nullptr)
        return;
    auto *iface = self->fAWDLInterface != nullptr
                      ? static_cast<AWDLInterface *>(self->fAWDLInterface)
                      : nullptr;
    uint8_t ev[36];
    uint64_t next = 100000;
    if ((itlAwStartPosted + itlAwStartIdle) % 4 == 0)
    {
        itlReportAWDLData(self); // about 4 per second
        if (iface != nullptr)
            iface->runPeerCache();
    }
    // Close the AW that just ended before opening the next, as the chip does.
    uint8_t end[40];
    if (iface != nullptr && activityWindowEnd(end, sizeof(end)))
        iface->postMessage(APPLE80211_M_AWDL_AVAILABILITY_WINDOW_END, end, sizeof(end), false);
    if (iface != nullptr && activityWindowStart(ev, &next))
    {
        iface->postMessage(APPLE80211_M_AWDL_AVAILABILITY_WINDOW_START, ev, sizeof(ev), false);
        ++itlAwStartPosted;
    }
    else
    {
        ++itlAwStartIdle;
    }
    if (next < 2000)
        next = 2000;
    if (next > 200000)
        next = 200000;
    sender->setTimeoutUS(uint32_t(next));
}

// See itlInfraStatsState. Runs from the 1 s watchdog inside the gate.
void AirportItlwm::reportInfraTraffic()
{
    if (!itlInfraStatsState)
    {
        itlInfraStatsState = kItlCleanBuild ? 1 : (itlResFlag("-awdlinfrastats", 0x1) ? 2 : 1);
    }
    if (itlInfraStatsState != 2)
        return;
    if (fNetIf == nullptr || bsdInterface == nullptr || fHalService == nullptr)
        return;
    ifnet_t bsd = bsdInterface->getIfnet();
    struct ifnet_stats_param st;
    memset(&st, 0, sizeof(st));
    if (bsd == nullptr || ifnet_stat(bsd, &st) != 0)
    {
        ++itlInfraStatFails;
        return;
    }
    auto delta = [](uint64_t now, uint64_t &last) -> int
    {
        const uint64_t d = now >= last ? now - last : 0; // a reset counter gives 0 once
        last = now;
        return d > 0x7fffffffULL ? 0x7fffffff : int(d);
    };
    const int allIn = delta(st.packets_in, itlInfraLastPkIn),
              allByIn = delta(st.bytes_in, itlInfraLastByIn);
    const int allOut = delta(st.packets_out, itlInfraLastPkOut),
              allByOut = delta(st.bytes_out, itlInfraLastByOut);
    const int mcIn = delta(st.multicasts_in, itlInfraLastMcIn),
              mcOut = delta(st.multicasts_out, itlInfraLastMcOut);
    if (!itlInfraStatsPrimed)
    { // the first read only sets the baseline
        itlInfraStatsPrimed = true;
        return;
    }
    // Unicast packets, with bytes in proportion (64-bit, no overflow for int inputs).
    int pkIn = 0, pkOut = 0;
    if (allIn > mcIn)
        pkIn = allIn - mcIn;
    if (allOut > mcOut)
        pkOut = allOut - mcOut;
    int byIn = 0, byOut = 0;
    if (allIn > 0)
        byIn = int((int64_t)allByIn * pkIn / allIn);
    if (allOut > 0)
        byOut = int((int64_t)allByOut * pkOut / allOut);
    itlInfraSumMcIn += mcIn;
    itlInfraSumMcOut += mcOut;
    auto netif = static_cast<IO80211SkywalkInterface *>(fNetIf);
    if (fHalService->get80211Controller()->ic_state == IEEE80211_S_RUN)
    {
        if (pkIn > 0)
            itlRecordInputPacket(netif, pkIn, byIn);
        if (pkOut > 0)
            itlRecordOutputPacket(netif, 0 /* APPLE80211_WME_AC_BE */, pkOut, byOut);
        itlInfraSumPkIn += pkIn;
        itlInfraSumByIn += byIn;
        itlInfraSumPkOut += pkOut;
        itlInfraSumByOut += byOut;
    }
    if (++itlInfraTicks % 5 == 0)
    {
        char s[220];
        snprintf(s, sizeof(s),
                 "ticks %u fails %u; reported (unicast) in %llu pkts %llu bytes, out %llu pkts "
                 "%llu bytes; "
                 "left out multicast/broadcast in %llu out %llu",
                 itlInfraTicks, itlInfraStatFails, (unsigned long long)itlInfraSumPkIn,
                 (unsigned long long)itlInfraSumByIn, (unsigned long long)itlInfraSumPkOut,
                 (unsigned long long)itlInfraSumByOut, (unsigned long long)itlInfraSumMcIn,
                 (unsigned long long)itlInfraSumMcOut);
        ITL_DIAG(setProperty("ITLInfraStats", s));
    }
}

// ItlwmRxErrors: reasons received frames were dropped, so an en0 input-error report (netstat -i)
// can distinguish decryption, replay, Block Ack reordering and association issues (#69).
// Every 5 s, and only after a change.
void AirportItlwm::publishRxErrors()
{
    if (++rxErrorsTick % 5)
        return;
    struct ieee80211com *ic = fHalService->get80211Controller();
    const struct ieee80211_stats &s = ic->ic_stats;
    uint32_t inputErrors = 0;
    if (ic->ic_ac.ac_if.netStat != nullptr)
        inputErrors = ic->ic_ac.ac_if.netStat->inputErrors;
    const uint32_t sum = inputErrors + s.is_ccmp_hw_notccm + s.is_ccmp_hw_micfail +
                         s.is_ccmp_replays + s.is_ccmp_decap_fail + s.is_rx_wepfail +
                         s.is_rx_unencrypted + s.is_rx_unauth + s.is_rx_wrongbss +
                         s.is_rx_notassoc + s.is_rx_tooshort + s.is_ht_rx_ba_winmiss +
                         s.is_ht_rx_ba_dup + s.is_ht_rx_frame_below_ba_winstart +
                         s.is_ht_rx_ba_unauth + s.is_ht_rx_ba_agreements;
    if (rxErrorsPublished && sum == rxErrorsLastSum)
        return;
    rxErrorsPublished = true;
    rxErrorsLastSum = sum;
    char text[480];
    snprintf(text, sizeof(text),
             "input errors %u; firmware not CCM %u, decrypt/MIC failed %u; CCMP replay %u, no "
             "key/ExtIV %u; "
             "software decrypt failed %u; unencrypted %u; port not valid %u; wrong BSS %u; not "
             "associated %u; "
             "too short %u; Block Ack window miss %u, duplicate %u, below window %u; "
             "Block Ack agreements %u, before port valid %u",
             inputErrors, s.is_ccmp_hw_notccm, s.is_ccmp_hw_micfail, s.is_ccmp_replays,
             s.is_ccmp_decap_fail, s.is_rx_wepfail, s.is_rx_unencrypted, s.is_rx_unauth,
             s.is_rx_wrongbss, s.is_rx_notassoc, s.is_rx_tooshort, s.is_ht_rx_ba_winmiss,
             s.is_ht_rx_ba_dup, s.is_ht_rx_frame_below_ba_winstart, s.is_ht_rx_ba_agreements,
             s.is_ht_rx_ba_unauth);
    ITL_DIAG(setProperty("ItlwmRxErrors", text));
}

void AirportItlwm::watchdogAction(IOTimerEventSource *timer)
{
    if (!fHalService)
        return;
    struct _ifnet *ifp = &fHalService->get80211Controller()->ic_ac.ac_if;
    (*ifp->if_watchdog)(ifp);
    reportInfraTraffic();    // -awdlinfrastats only
    itlReportAWDLData(this); // -awdlstats only (also from the AW-start timer)
#if defined(AWDL_NATIVE)
    if (fAWDLInterface)
        static_cast<AWDLInterface *>(fAWDLInterface)
            ->runPeerCache(); // also from the AW-start timer
#endif
    if (!itlAwStartState)
    { // started once, from the watchdog
        itlAwStartState = 1;
        if (itlResFlag("-awdlawstart", 0x1))
            itlAwStartState = 2;
        if (itlAwStartState == 2 && fWatchdogWorkLoop)
        {
            itlAwStartTimer = IOTimerEventSource::timerEventSource(this, itlAwStartFire);
            if (itlAwStartTimer &&
                fWatchdogWorkLoop->addEventSource(itlAwStartTimer) == kIOReturnSuccess)
            {
                itlAwStartTimer->setTimeoutMS(100);
            }
            else
            {
                OSSafeReleaseNULL(itlAwStartTimer);
            }
        }
    }
    if (itlAwStartTimer && ++itlAwStartWatch % 5 == 0)
    {
        char aw[96];
        snprintf(aw, sizeof(aw), "posted %u idle %u", itlAwStartPosted, itlAwStartIdle);
        ITL_DIAG(setProperty("AWDL_AwStartPosts", aw));
    }
    if (itlAwdlStatsState == 2 && itlAwStartWatch % 5 == 0)
    {
        char st[160];
        snprintf(st, sizeof(st),
                 "calls %u; rx seen %u added %u; tx seen %u added %u; no path %u; not a peer "
                 "manager %u%s",
                 itlAwdlStatsCalls, itlAwdlStatsLastRx, itlAwdlStatsAdded, itlAwdlStatsLastTx,
                 itlAwdlStatsAddedTx, itlAwdlStatsNoPath, itlAwdlStatsWrongPm,
                 buildVerified() ? "" : " (-awdlanybuild)");
        ITL_DIAG(setProperty("AWDL_DataStats", st));
    }
    publishRxErrors();
#ifdef AIRPORT_WCL
    // ItlwmWCLTrace (WCL.cpp): published once a second, only when new data was recorded.
    {
        static uint32_t traceVersion = UINT32_MAX;
        static char traceText[3072];
        if (itlWCLTraceText(traceText, sizeof(traceText), &traceVersion))
            ITL_DIAG(setProperty("ItlwmWCLTrace", traceText));
    }
#endif
#ifdef AIRPORT_WCL
    if (fNetIf)
        static_cast<AirportItlwmSkywalkInterface *>(fNetIf)->wclPostLinkQuality();
#else
    if (fNetIf)
        static_cast<AirportItlwmSkywalkInterface *>(fNetIf)->postLinkQuality();
#endif

    watchdogTimer->setTimeoutMS(kWatchDogTimerPeriod);
}

void AirportItlwm::fakeScanDone(OSObject *owner, IOTimerEventSource *sender)
{
#ifndef AIRPORT_WCL
    UInt32 msg = 0;
#endif
    AirportItlwm *that = (AirportItlwm *)owner;
#ifdef AIRPORT_WCL
    if (that->fNetIf)
        static_cast<AirportItlwmSkywalkInterface *>(that->fNetIf)->completeWCLScan();
#else
    if (that && that->fNetIf)
        that->fNetIf->postMessage(APPLE80211_M_SCAN_DONE, &msg, 4, 0);
#endif
}

extern bool buildAllowed();
extern const char *buildStatus();

bool AirportItlwm::init(OSDictionary *properties)
{
    XYLog("%s\n", __PRETTY_FUNCTION__);
    bool ret = super::init(properties);
    awdlSyncEnable = true;
    fAWDLInterface = nullptr;
    int awdlBootValue = 0;
    // AirDrop starts only on a macOS build with a verified Wi-Fi stack (AWDLBuildGuard.cpp).
    awdlInterfaceTest = buildAllowed() && featureEnabled("-awdliface");
    ITL_DIAG(setProperty("AWDLBuildCheck", buildStatus()));
    // Since 0.7.0-alpha.2: whether the tested set is active without flags (read by
    // check_compat.sh).
    ITL_DIAG(setProperty("AWDLDefaults",
                featureDefaults() ? "on: the tested set needs no Wi-Fi flags"
                                  : "off (-awdlnodefaults): only the flags that are set count"));
    awdlRawSamples =
        kItlCleanBuild ? false
                       : PE_parse_boot_argn("-awdlsamples", &awdlBootValue, sizeof(awdlBootValue));
    awdlExtendFrames = featureEnabled("-awdlelicit");
    awdlCreateRequests = 0;
    awdlManagementInputEnabled = false;
    awdlManagementActive = 0;
    ITL_DIAG(setProperty("AWDLInterfaceBuild", AWDL_BUILD_TAG));
    ITL_DIAG(setProperty("AWDLInterfaceTestEnabled",
                awdlInterfaceTest ? kOSBooleanTrue : kOSBooleanFalse));
    OSNumber *requests = OSNumber::withNumber(static_cast<UInt64>(0), 64);
    if (requests)
    {
        ITL_DIAG(setProperty("AWDLCreateRequests", requests));
        requests->release();
    }
    power_state = 0;
    memset(geo_location_cc, 0, sizeof(geo_location_cc));
    return ret;
}

IOService *AirportItlwm::probe(IOService *provider, SInt32 *score)
{
    XYLog("%s\n", __PRETTY_FUNCTION__);
    IOPCIEDeviceWrapper *wrapper = OSDynamicCast(IOPCIEDeviceWrapper, provider);
    if (!wrapper)
    {
        XYLog("%s Not a IOPCIEDeviceWrapper instance\n", __FUNCTION__);
        return NULL;
    }
    pciNub = wrapper->pciNub;
    // The wrapper owns its reference; this reference is ours and is released in releaseAll or free.
    ItlHalService *hal = wrapper->halForStart();
    if (fHalService != hal)
    {
        OSSafeReleaseNULL(fHalService);
        fHalService = hal;
        if (fHalService)
            fHalService->retain();
    }
    if (!pciNub || !fHalService)
    {
        XYLog("%s Not a valid IOPCIEDeviceWrapper instance\n", __FUNCTION__);
        return NULL;
    }
    return super::probe(provider, score);
}

#define LOWER32(x) ((uint64_t)(x) & 0xffffffff)
#define HIGHER32(x) ((uint64_t)(x) >> 32)

bool AirportItlwm::initCCLogs()
{
    CCPipeOptions driverLogOptions = {0};
    driverLogOptions.pipe_type = 0;
    driverLogOptions.log_data_type = 1;
    driverLogOptions.pipe_size = 0x200000;
    driverLogOptions.min_log_size_notify = 0xccccc;
    driverLogOptions.notify_threshold = 1000;
    strlcpy(driverLogOptions.file_name, "Itlwm_Logs", sizeof(driverLogOptions.file_name));
    snprintf(driverLogOptions.name, sizeof(driverLogOptions.name), "wlan%d", 0);
    strlcpy(driverLogOptions.directory_name, "WiFi", sizeof(driverLogOptions.directory_name));
    driverLogOptions.pad9 = 0x1000000;
    driverLogOptions.pad10 = 2;
    driverLogOptions.file_options = 0;
    driverLogOptions.log_policy = 0;
    driverLogPipe = CCPipe::withOwnerNameCapacity(this, "com.zxystd.AirportItlwm", "DriverLogs",
                                                  &driverLogOptions);
    XYLog("%s driverLogPipeRet %d\n", __FUNCTION__, driverLogPipe != NULL);
#ifdef AIRPORT_WCL
    if (!driverLogPipe || !getWorkLoop())
        return false;
    // The factory only initializes the pipe. startPipe creates its event sources.
    // Qualify the native method: do not dispatch through the legacy CCPipe header.
    driverLogPipeStarted = driverLogPipe->CCPipe::startPipe();
    if (!driverLogPipeStarted)
        return false;
    CCStreamOptions loggerOptions = {};
    CCStream *logger = CCStream::withPipeAndName(driverLogPipe, "AirportItlwm", &loggerOptions);
    driverLogger = OSDynamicCast(CCLogStream, logger);
    if (!driverLogger)
    {
        OSSafeReleaseNULL(logger);
        return false;
    }
#endif

    memset(&driverLogOptions, 0, sizeof(driverLogOptions));
    driverLogOptions.pipe_type = 0;
    driverLogOptions.log_data_type = 0;
    driverLogOptions.pipe_size = 0x200000;
    driverLogOptions.min_log_size_notify = 0xccccc;
    driverLogOptions.notify_threshold = 1000;
    strlcpy(driverLogOptions.file_name, "AppleBCMWLAN_Datapath",
            sizeof(driverLogOptions.file_name));
    strlcpy(driverLogOptions.directory_name, "WiFi", sizeof(driverLogOptions.directory_name));
    driverLogOptions.pad9 = HIGHER32(0x202800000);
    driverLogOptions.pad10 = LOWER32(0x202800000);
    driverLogOptions.file_options = 0;
    driverLogOptions.log_policy = 0;
    driverDataPathPipe = CCPipe::withOwnerNameCapacity(this, "com.zxystd.AirportItlwm",
                                                       "DatapathEvents", &driverLogOptions);
    XYLog("%s driverDataPathPipeRet %d\n", __FUNCTION__, driverDataPathPipe != NULL);
#ifdef AIRPORT_WCL
    if (!driverDataPathPipe)
        return false;
    driverDataPathPipeStarted = driverDataPathPipe->CCPipe::startPipe();
    if (!driverDataPathPipeStarted)
        return false;
#endif

    memset(&driverLogOptions, 0, sizeof(driverLogOptions));
    driverLogOptions.pipe_type = 0x200000001;
    driverLogOptions.log_data_type = 2;
    strlcpy(driverLogOptions.file_name, "StateSnapshots", sizeof(driverLogOptions.file_name));
    strlcpy(driverLogOptions.name, "0", sizeof(driverLogOptions.name));
    strlcpy(driverLogOptions.directory_name, "WiFi", sizeof(driverLogOptions.directory_name));
    driverLogOptions.pipe_size = 128;
    driverSnapshotsPipe = CCPipe::withOwnerNameCapacity(this, "com.zxystd.AirportItlwm",
                                                        "StateSnapshots", &driverLogOptions);
    XYLog("%s driverSnapshotsPipeRet %d\n", __FUNCTION__, driverSnapshotsPipe != NULL);
#ifdef AIRPORT_WCL
    if (!driverSnapshotsPipe)
        return false;
    driverSnapshotsPipeStarted = driverSnapshotsPipe->CCPipe::startPipe();
    if (!driverSnapshotsPipeStarted)
        return false;
#endif

    CCStreamOptions faultReportOptions = {0};
    faultReportOptions.stream_type = 1;
    faultReportOptions.console_level = 0xFFFFFFFFFFFFFFFF;
#ifdef AIRPORT_WCL
    driverFaultStream =
        CCStream::withPipeAndName(driverSnapshotsPipe, "FaultReporter", &faultReportOptions);
    CCDataStream *dataStream = OSDynamicCast(CCDataStream, driverFaultStream);
    if (!dataStream || !_fWorkloop)
    {
        return false;
    }
    driverCoreFaultReporter = CCFaultReporter::withStreamWorkloop(dataStream, _fWorkloop);
    if (!driverCoreFaultReporter)
    {
        return false;
    }
    driverFaultReporter = IO80211FaultReporter::allocWithParams(driverCoreFaultReporter);
    if (!OSDynamicCast(CommonFaultReporter, driverFaultReporter))
    {
        return false;
    }
#else
    driverFaultReporter =
        CCStream::withPipeAndName(driverSnapshotsPipe, "FaultReporter", &faultReportOptions);
#endif
    XYLog("%s driverFaultReporterRet %d\n", __FUNCTION__, driverFaultReporter != NULL);
    return driverLogPipe && driverDataPathPipe && driverSnapshotsPipe && driverFaultReporter;
}

#ifdef AIRPORT_WCL
extern void itlMccSetBiosCountry(uint16_t);
// With -awdlmccprobe only: record the ACPI method results for this Wi-Fi card.
// Linux uses WRDD as the BIOS country source. Nothing here consumes the values.
static void itlMccProbeReadBios(IOPCIDevice *pci)
{
    int dummy;
    if (!PE_parse_boot_argn("-awdlmccprobe", &dummy, sizeof(dummy)))
        return;
    auto *root = IORegistryEntry::getRegistryRoot();
    auto *acpi = OSDynamicCast(IOACPIPlatformDevice, pci->getProperty("acpi-device"));
    ITL_DIAG(root->setProperty("ITLMCCAcpiDevice", acpi ? "found" : "missing"));
    if (!acpi)
        return;
    auto read = [&](const char *method, const char *valueKey, const char *resultKey)
    {
        OSObject *value = nullptr;
        const IOReturn result = acpi->evaluateObject(method, &value);
        ITL_DIAG(root->setProperty(resultKey, result, 32));
        if (value)
        {
            ITL_DIAG(root->setProperty(valueKey, value));
            value->release();
        }
    };
    read("_ADR", "ITLMCCAcpiADR", "ITLMCCAcpiADRResult");
    read("WRDD", "ITLMCCAcpiWRDD", "ITLMCCAcpiWRDDResult");
    read("WRDS", "ITLMCCAcpiWRDS", "ITLMCCAcpiWRDSResult");
    // WRDD is (revision, (domain, country)), where domain 7 denotes Wi-Fi.
    auto *table = OSDynamicCast(OSArray, root->getProperty("ITLMCCAcpiWRDD"));
    auto *entry = table ? OSDynamicCast(OSArray, table->getObject(1)) : nullptr;
    auto *domain = entry ? OSDynamicCast(OSNumber, entry->getObject(0)) : nullptr;
    auto *country = entry ? OSDynamicCast(OSNumber, entry->getObject(1)) : nullptr;
    if (domain == nullptr || country == nullptr)
        return;
    if (domain->unsigned32BitValue() != 7)
        return;
    if (country->unsigned32BitValue() > 0xffff)
        return;
    itlMccSetBiosCountry(uint16_t(country->unsigned32BitValue()));
}
#endif

// #14: on start failure the controller node disappears and driver messages (kprintf only) are
// lost. During start they also enter the log ring; a failed start copies them to the PCI
// device, which persists, as ItlwmStartLog. A successful start removes the property.
bool AirportItlwm::start(IOService *provider)
{
    const uint32_t mark = itlLogMark();
    itlLogStartup = true;
    const bool started = startDriver(provider);
    itlLogStartup = false;
    if (IOPCIDevice *device = pciNub)
    {
        if (started)
        {
            device->removeProperty("ItlwmStartLog");
            ITL_DIAG(device->setProperty("ItlwmStartResult", "started"));
        }
        else
        {
            if (OSArray *lines = itlLogCopySince(mark))
            {
                ITL_DIAG(device->setProperty("ItlwmStartLog", lines));
                lines->release();
            }
            ITL_DIAG(device->setProperty("ItlwmStartResult", "failed"));
        }
    }
    return started;
}

// Reverses, in reverse order, what startDriver completed so far (audit P-A07). Previously each
// failure path undid only part: some skipped releaseAll() (leaving CC log pipes and streams), one
// skipped super::stop(), and failures after HAL attach skipped fHalService->detach(), so
// the HAL retained its interrupt source, timers, task queue and firmware while releaseAll() dropped
// the controller's references. This mirrors stop(); the HAL is released first, so nothing
// can interrupt or run a task during the remainder.
bool AirportItlwm::failStart(IOService *provider, const StartProgress &progress)
{
    XYLog("start: undoing (super %d, HAL %d, interface %d/%d)\n", progress.superStarted,
          progress.halAttached, progress.netIfAttached, progress.interfaceAttached);
    if (progress.halAttached && fHalService)
        fHalService->detach(pciNub);
    if (fNetIf)
    {
        if (progress.interfaceAttached)
            detachInterface(fNetIf, true);
        else if (progress.netIfAttached)
            fNetIf->detach(this);
        OSSafeReleaseNULL(fNetIf);
    }
    if (progress.superStarted)
        super::stop(provider);
    releaseAll();
    return false;
}

bool AirportItlwm::startDriver(IOService *provider)
{
    // Each kext targets one macOS version whose IO80211 class layouts it depends on.
    // On any other version it refuses to start rather than risk a kernel panic.
#if __IO80211_TARGET == __MAC_15_2
    if (version_major != 24 || version_minor < 2)
    {
        IOLog("AirportItlwm: this kext is for macOS Sequoia; not starting on Darwin %d.%d\n",
              version_major, version_minor);
        return false;
    }
#elif __IO80211_TARGET == __MAC_26_0
    if (version_major != 25)
    {
        IOLog("AirportItlwm: this kext is for macOS Tahoe; not starting on Darwin %d.%d\n",
              version_major, version_minor);
        return false;
    }
#elif __IO80211_TARGET == __MAC_14_4
    // Sonoma 14.4 and later (Darwin 23.4+): IO80211FamilyV2 changed its API at 14.4.
    if (version_major != 23 || version_minor < 4)
    {
        IOLog("AirportItlwm: this kext is for macOS Sonoma 14.4 or later; not starting on Darwin "
              "%d.%d\n",
              version_major, version_minor);
        return false;
    }
#endif
    XYLog("%s\n", __PRETTY_FUNCTION__);
    struct IOSkywalkEthernetInterface::RegistrationInfo registInfo;
    int boot_value = 0;
    StartProgress progress{};
    auto bail = [&](const char *reason) -> bool {
        XYLog("%s\n", reason);
        return failStart(provider, progress);
    };
    auto bootFlag = [&](const char *token) -> bool {
        return PE_parse_boot_argn(token, &boot_value, sizeof(boot_value));
    };

    enum Stage {
        stBuiltIn, stSuperStart, stMedium, stHalInit, stAttach, stNetIf, stRegister, stPublish
    };
    Stage stage = stBuiltIn;
    while (true)
    {
        switch (stage)
        {
            case stBuiltIn: {
                UInt8 builtIn = 0;
                if (OSData *builtInData = OSData::withBytes(&builtIn, sizeof(builtIn)))
                { // released (audit P-A07)
                    ITL_DIAG(setProperty("built-in", builtInData));
                    builtInData->release();
                }
                ITL_DIAG(setProperty("DriverKitDriver", kOSBooleanFalse));
#ifdef AIRPORT_WCL
                if (!initCCLogs())
                    return bail("start: CCLog init fail");
#endif
                stage = stSuperStart;
                break;
            }
            case stSuperStart: {
                if (!super::start(provider))
                    return bail("start: IO80211Controller::start fail");
                progress.superStarted = true;
                pciNub->setBusMasterEnable(true);
                pciNub->setIOEnable(true);
                pciNub->setMemoryEnable(true);
                pciNub->configWrite8(0x41, 0);
                if (pciNub->requestPowerDomainState(kIOPMPowerOn,
                                                    (IOPowerConnection *)getParentEntry(gIOPowerPlane),
                                                    IOPMLowestState) != IOPMNoErr)
                    return bail("start: PCI power domain request fail");
                if (!initPCIPowerManagment(pciNub))
                    return bail("start: PCI power management init fail");
                if (_fWorkloop == nullptr)
                    return bail("No _fWorkloop!!");
                _fCommandGate =
                    IOCommandGate::commandGate(this, (IOCommandGate::Action)AirportItlwm::tsleepHandler);
                if (_fCommandGate == nullptr)
                    return bail("No command gate!!");
                _fWorkloop->addEventSource(_fCommandGate);
                stage = stMedium;
                break;
            }
            case stMedium: {
                const IONetworkMedium *primaryMedium = nullptr;
                bool mediumOk = createMediumTables(&primaryMedium);
                if (mediumOk)
                    mediumOk = setCurrentMedium(primaryMedium);
                if (mediumOk)
                    mediumOk = setSelectedMedium(primaryMedium);
                if (!mediumOk)
                    return bail("setup medium fail");
                stage = stHalInit;
                break;
            }
            case stHalInit: {
                if (!fHalService->initWithController(this, _fWorkloop, _fCommandGate))
                    return bail("start: HAL init fail");
                fHalService->get80211Controller()->ic_event_handler = eventHandler;

                if (bootFlag("-novht"))
                    fHalService->get80211Controller()->ic_userflags |= IEEE80211_F_NOVHT;
                if (bootFlag("-noht40"))
                    fHalService->get80211Controller()->ic_userflags |= IEEE80211_F_NOHT40;

#ifdef AIRPORT_WCL
                itlMccProbeReadBios(pciNub);
                int heEnabled = 0;
                /* The documented token is awdl_he=1, while OpenCore boot-args are often
                 * written -awdl_he=1. PE_parse_boot_argn matches token text, so accept
                 * either spelling; otherwise HEON never reaches the controller and the
                 * PHY table remains a/b/g/n/ac. */
                auto parseHe = [&](const char *primary, const char *fallback) -> bool {
                    if (PE_parse_boot_argn(primary, &heEnabled, sizeof(heEnabled)))
                        return true;
                    return PE_parse_boot_argn(fallback, &heEnabled, sizeof(heEnabled));
                };
                if (parseHe("awdl_he", "-awdl_he") && heEnabled == 1)
                    fHalService->get80211Controller()->ic_userflags |= IEEE80211_F_HEON;
                auto bootRangeU32 = [](const char *token, uint32_t lo, uint32_t hi, uint32_t *slot) -> void {
                    uint32_t v = 0;
                    if (PE_parse_boot_argn(token, &v, sizeof(v)) && v >= lo && v <= hi)
                        *slot = v;
                };
                // itlwm_scanout=N (120..480 TU): longer off-home visits during full scans while
                // associated, covering several passive channels per visit. Out of range or unset: 120.
                {
                    extern uint32_t itlScanMaxOutTU;
                    bootRangeU32("itlwm_scanout", 120, 480, &itlScanMaxOutTU);
                    ITL_DIAG(setProperty("ItlwmScanMaxOutTU", itlScanMaxOutTU ? itlScanMaxOutTU : 120U, 32));
                }
                // itlwm_lqmint=N (1..60 s): send WCL link-quality updates only on a 3 dB RSSI change or every N
                // s.
                {
                    extern uint32_t itlLqmMinIntervalSec;
                    bootRangeU32("itlwm_lqmint", 1, 60, &itlLqmMinIntervalSec);
                    ITL_DIAG(setProperty("ItlwmLqmMinIntervalSec", itlLqmMinIntervalSec, 32));
                }
#endif
                stage = stAttach;
                break;
            }
            case stAttach: {
                if (!fHalService->attach(pciNub))
                    return bail("attach fail");
                progress.halAttached = true;
                // The watchdog runs on the main work loop, so its action shares the gate with interrupt
                // and request paths. On a separate loop it modified driver and 802.11 state (sc_tx_timer,
                // state changes, link quality) concurrently.
                fWatchdogWorkLoop = _fWorkloop;
                if (fWatchdogWorkLoop != nullptr)
                    fWatchdogWorkLoop->retain();
                if (fWatchdogWorkLoop == nullptr)
                    return bail("init watchdog workloop fail");
                watchdogTimer = IOTimerEventSource::timerEventSource(
                    this,
                    OSMemberFunctionCast(IOTimerEventSource::Action, this, &AirportItlwm::watchdogAction));
                if (watchdogTimer == nullptr)
                    return bail("init watchdog fail");
                fWatchdogWorkLoop->addEventSource(watchdogTimer);
                scanSource = IOTimerEventSource::timerEventSource(this, &fakeScanDone);
#ifdef AIRPORT_WCL
                if (!scanSource || _fWorkloop->addEventSource(scanSource) != kIOReturnSuccess)
                    return failStart(provider, progress);
#else
                _fWorkloop->addEventSource(scanSource);
#endif
                scanSource->enable();
                stage = stNetIf;
                break;
            }
            case stNetIf: {
                fNetIf = new AirportItlwmSkywalkInterface;
#ifdef AIRPORT_WCL
                if (!fNetIf || !static_cast<AirportItlwmSkywalkInterface *>(fNetIf)->init(this))
                {
#else
                if (!fNetIf || !fNetIf->init(this))
                {
#endif
                    return bail("Skywalk interface init fail");
                }
                fNetIf->setInterfaceRole(1);
                fNetIf->setInterfaceId(1);

#ifndef AIRPORT_WCL
                if (!initCCLogs())
                    return bail("CCLog init fail");
#endif
                if (!fNetIf->attach(this))
                    return bail("attach to service fail");
                progress.netIfAttached = true;
                if (!attachInterface(fNetIf, this))
                    return bail("attach to interface fail");
                progress.interfaceAttached = true;
                if (!IONetworkController::attachInterface((IONetworkInterface **)&bsdInterface,
#ifdef AIRPORT_WCL
                                                          false
#else
                                                          true
#endif
                                                          ))
                    return bail("attach to IONetworkController interface fail");
                stage = stRegister;
                break;
            }
            case stRegister: {
                memset(&registInfo, 0, sizeof(registInfo));
                if (!fNetIf->initRegistrationInfo(&registInfo, 1, sizeof(registInfo)))
                    return bail("initRegistrationInfo fail");
                auto allocRegInfo = [&]() -> bool {
                    fNetIf->mExpansionData->fRegistrationInfo =
                        (struct IOSkywalkNetworkInterface::RegistrationInfo *)IOMalloc(
                            sizeof(struct IOSkywalkNetworkInterface::RegistrationInfo));
                    fNetIf->mExpansionData2->fRegistrationInfo =
                        (struct IOSkywalkEthernetInterface::RegistrationInfo *)IOMalloc(
                            sizeof(struct IOSkywalkEthernetInterface::RegistrationInfo));
                    return fNetIf->mExpansionData->fRegistrationInfo != nullptr &&
                           fNetIf->mExpansionData2->fRegistrationInfo != nullptr;
                };
                auto copyRegInfo = [&]() {
                    memcpy(fNetIf->mExpansionData->fRegistrationInfo, &registInfo, sizeof(registInfo));
                    memcpy(fNetIf->mExpansionData2->fRegistrationInfo, &registInfo, sizeof(registInfo));
                };
#ifdef AIRPORT_WCL
                if (!allocRegInfo())
                    return failStart(provider, progress);
                copyRegInfo();
                if (fNetIf->getInterfaceRole() == 1)
                    fNetIf->deferBSDAttach(true);
                if (!fNetIf->start(this))
                    return failStart(provider, progress);
#else
                if (!fNetIf->initRegistrationInfo(&registInfo, 1, sizeof(registInfo)))
                    return bail("initRegistrationInfo fail");
                allocRegInfo();
                copyRegInfo();
                if (fNetIf->getInterfaceRole() == 1)
                    fNetIf->deferBSDAttach(true);
                fNetIf->start(this);
#endif
                stage = stPublish;
                break;
            }
            case stPublish: {
                setLinkStatus(kIONetworkLinkValid);
                if (TAILQ_EMPTY(&fHalService->get80211Controller()->ic_ess))
                    fHalService->get80211Controller()->ic_flags |= IEEE80211_F_AUTO_JOIN;
                // The HAL built its rate set at first firmware load; record the card's streams for
                // -awdlcaps.
                ITL_DIAG(setProperty("ItlwmCardStreams",
                            uint32_t(noteCardStreams(fHalService->get80211Controller())), 32));
#ifdef AIRPORT_WCL
                awdlManagementInputEnabled = true;
                bsdInterface->registerService();
#else
                awdlManagementInputEnabled = true;
#endif
                registerService();
                return true;
            }
        }
    }
}

void AirportItlwm::stop(IOService *provider)
{
#if defined(AWDL_NATIVE)
    if (_fWorkloop)
    {
        _fWorkloop->runAction(
            [](OSObject *owner, void *, void *, void *, void *) -> IOReturn
            {
                auto *controller = static_cast<AirportItlwm *>(owner);
                controller->awdlManagementInputEnabled = false;
                // An active native callback may temporarily release the gate.
                // Track this explicitly; one empty gated action does not drain it.
                while (controller->awdlManagementActive)
                    _fWorkloop->commandSleep(&controller->awdlManagementActive, 0);
                return kIOReturnSuccess;
            },
            this, nullptr, nullptr, nullptr, nullptr);
    }
    // Return native queued buffers and halt the AWDL peer manager while its
    // controller and management pool remain live, before super::stop().
    teardownAWDLInterface();
#endif
    XYLog("%s\n", __PRETTY_FUNCTION__);
    XYLog("%s\n", __PRETTY_FUNCTION__);
    struct _ifnet *ifp = &fHalService->get80211Controller()->ic_ac.ac_if;
#ifdef AIRPORT_WCL
    if (fNetIf)
        static_cast<AirportItlwmSkywalkInterface *>(fNetIf)->stopWCL();
#endif
    super::stop(provider);
    disableAdapter(bsdInterface);
    setLinkStatus(kIONetworkLinkValid);
    fHalService->detach(pciNub);
    ether_ifdetach(ifp);
    detachInterface(fNetIf, true);
    OSSafeReleaseNULL(fNetIf);
    releaseAll();
}

void AirportItlwm::free()
{
    XYLog("%s\n", __PRETTY_FUNCTION__);
    if (fHalService != NULL)
    {
        fHalService->release();
        fHalService = NULL;
    }
    if (syncFrameTemplate != NULL && syncFrameTemplateLength > 0)
    {
        IOFree(syncFrameTemplate, syncFrameTemplateLength);
        syncFrameTemplateLength = 0;
        syncFrameTemplate = NULL;
    }
    if (roamProfile != NULL)
    {
        IOFree(roamProfile, sizeof(struct apple80211_roam_profile_band_data));
        roamProfile = NULL;
    }
    if (btcProfile != NULL)
    {
        IOFree(btcProfile, sizeof(struct apple80211_btc_profiles_data));
        btcProfile = NULL;
    }
    super::free();
}

bool AirportItlwm::createWorkQueue()
{
    XYLog("%s %d\n", __FUNCTION__, _fWorkloop != 0);
    return _fWorkloop != 0;
}

#ifdef AIRPORT_WCL
IOWorkLoop *AirportItlwm::getWorkLoop() const
{
    return _fWorkloop;
}
#endif

IO80211WorkQueue *AirportItlwm::getWorkQueue()
#ifdef AIRPORT_WCL
    const
#endif
{
    return _fWorkloop;
}

#ifdef AIRPORT_WCL
CommonFaultReporter *AirportItlwm::getFaultReporterFromDriver()
#else
void *AirportItlwm::getFaultReporterFromDriver()
#endif
{
    return driverFaultReporter;
}

IOReturn AirportItlwm::enable(IO80211SkywalkInterface *netif)
{
    XYLog("%s\n", __PRETTY_FUNCTION__);
    super::enable(netif);
    if (!_fCommandGate) // audit D05
        return kIOReturnNotReady;
    _fCommandGate->enable();
    if (power_state)
        enableAdapterWhenPowered();
    return kIOReturnSuccess;
}

IOReturn AirportItlwm::disable(IO80211SkywalkInterface *netif)
{
    XYLog("%s\n", __PRETTY_FUNCTION__);
    super::disable(netif);
    setLinkStatus(kIONetworkLinkValid);
    return kIOReturnSuccess;
}

bool AirportItlwm::configureInterface(IONetworkInterface *netif)
{
    IONetworkData *nd;
    struct _ifnet *ifp = &fHalService->get80211Controller()->ic_ac.ac_if;

    if (super::configureInterface(netif) == false)
    {
        XYLog("super failed\n");
        return false;
    }

    nd = netif->getParameter(kIONetworkStatsKey);
    if (!nd || !(fpNetStats = (IONetworkStats *)nd->getBuffer()))
    {
        XYLog("network statistics buffer unavailable?\n");
        return false;
    }
    ifp->netStat = fpNetStats;
    ether_ifattach(ifp, OSDynamicCast(IOEthernetInterface, netif));
    fpNetStats->collisions = 0;
#ifdef __PRIVATE_SPI__
#ifdef AIRPORT_WCL
    if (netif->configureOutputPullModel(
            fHalService->getDriverInfo()->getTxQueueSize(), kIONetworkWorkLoopSynchronous, 0,
            IOEthernetInterface::kOutputPacketSchedulingModelNormal, 0) != kIOReturnSuccess)
        return false;
#else
    netif->configureOutputPullModel(fHalService->getDriverInfo()->getTxQueueSize(), 0, 0,
                                    IOEthernetInterface::kOutputPacketSchedulingModelNormal, 0);
#endif
#endif

    return true;
}

IONetworkInterface *AirportItlwm::createInterface()
{
    AirportItlwmEthernetInterface *netif = new AirportItlwmEthernetInterface;
    if (!netif)
        return NULL;
    if (!netif->initWithSkywalkInterfaceAndProvider(this, fNetIf))
    {
        netif->release();
        return NULL;
    }
    return netif;
}

bool AirportItlwm::createMediumTables(const IONetworkMedium **primary)
{
    IONetworkMedium *medium;

    OSDictionary *mediumDict = OSDictionary::withCapacity(2);
    if (mediumDict == NULL)
    {
        XYLog("Cannot allocate OSDictionary\n");
        return false;
    }

    medium = IONetworkMedium::medium(kIOMediumIEEE80211, 54000000);
    IONetworkMedium::addMedium(mediumDict, medium);
    medium->release();
    if (primary)
    {
        *primary = medium;
    }
    medium = IONetworkMedium::medium(kIOMediumIEEE80211None, 0);
    IONetworkMedium::addMedium(mediumDict, medium);
    medium->release();

    bool result = publishMediumDictionary(mediumDict);
    if (!result)
    {
        XYLog("Cannot publish medium dictionary!\n");
    }

    mediumDict->release();
    return result;
}

IOReturn AirportItlwm::selectMedium(const IONetworkMedium *medium)
{
    setSelectedMedium(medium);
    return kIOReturnSuccess;
}

bool AirportItlwm::setLinkStatus(UInt32 status, const IONetworkMedium *activeMedium, UInt64 speed,
                                 OSData *data)
{
    struct _ifnet *ifq = &fHalService->get80211Controller()->ic_ac.ac_if;
    if (status == currentStatus)
    {
        return true;
    }
    bool ret = super::setLinkStatus(status, activeMedium, speed, data);
    currentStatus = status;
    if (fNetIf)
    {
        if (status & kIONetworkLinkActive)
        {
#ifdef __PRIVATE_SPI__
            bsdInterface->startOutputThread();
#endif
            getCommandGate()->runAction(setLinkStateGated, (void *)kIO80211NetworkLinkUp,
                                        (void *)0);
            //            fNetIf->setLinkQualityMetric(100);
        }
        else if (!(status & kIONetworkLinkNoNetworkChange))
        {
#ifdef __PRIVATE_SPI__
            bsdInterface->stopOutputThread();
            bsdInterface->flushOutputQueue();
#endif
            ifq_flush(&ifq->if_snd);
            mq_purge(&fHalService->get80211Controller()->ic_mgtq);
            getCommandGate()->runAction(
                setLinkStateGated, (void *)kIO80211NetworkLinkDown,
                (void *)fHalService->get80211Controller()->ic_deauth_reason);
        }
    }
    return ret;
}

IOReturn AirportItlwm::setLinkStateGated(OSObject *target, void *arg0, void *arg1, void *arg2,
                                         void *arg3)
{
    AirportItlwm *that = OSDynamicCast(AirportItlwm, target);
#ifdef AIRPORT_WCL
    that->bsdInterface->setLinkState((IO80211LinkState)(uint64_t)arg0);
    static_cast<AirportItlwmSkywalkInterface *>(that->fNetIf)
        ->handleWCLLink((IO80211LinkState)(uint64_t)arg0 == kIO80211NetworkLinkUp);
    return kIOReturnSuccess;
#else
    IOReturn ret =
        that->fNetIf->setLinkState((IO80211LinkState)(uint64_t)arg0, (unsigned int)(uint64_t)arg1);
    that->fNetIf->setRunningState((IO80211LinkState)(uint64_t)arg0 == kIO80211NetworkLinkUp);
    that->fNetIf->postMessage(APPLE80211_M_LINK_CHANGED, NULL, 0, false);
    that->fNetIf->postMessage(APPLE80211_M_BSSID_CHANGED, NULL, 0, false);
    that->fNetIf->postMessage(APPLE80211_M_SSID_CHANGED, NULL, 0, false);
    if ((IO80211LinkState)(uint64_t)arg0 == kIO80211NetworkLinkUp)
    {
        that->fNetIf->reportLinkStatus(3, 0x80);
    }
    else
    {
        that->fNetIf->reportLinkStatus(1, 0);
    }
    that->bsdInterface->setLinkState((IO80211LinkState)(uint64_t)arg0);
    return ret;
#endif
}

#ifdef __PRIVATE_SPI__
IOReturn AirportItlwm::outputStart(IONetworkInterface *interface, IOOptionBits options)
{
    struct _ifnet *ifp = &fHalService->get80211Controller()->ic_ac.ac_if;
    mbuf_t m = NULL;
#ifdef AIRPORT_WCL
    if (!ifp->if_snd.queue)
        return kIOReturnNoResources;
    if (!ifq_empty(&ifp->if_snd))
        (*ifp->if_start)(ifp);
    const uint32_t capacity = ifp->if_snd.queue->getCapacity();
    const uint32_t queued = ifq_len(&ifp->if_snd);
    if (ifq_is_oactive(&ifp->if_snd) || queued >= capacity)
        return kIOReturnNoResources;
    const uint32_t count = MIN(32U, capacity - queued);
    if (interface->dequeueOutputPackets(count, &m) != kIOReturnSuccess || !m)
        return kIOReturnSuccess;
    while (m)
    {
        mbuf_t next = mbuf_nextpkt(m);
        mbuf_setnextpkt(m, NULL);
        enqueuePacket(m);
        m = next;
    }
    (*ifp->if_start)(ifp);
    if (ifq_is_oactive(&ifp->if_snd))
        return kIOReturnNoResources;
    return kIOReturnSuccess;
#else
    if (ifq_is_oactive(&ifp->if_snd))
        return kIOReturnNoResources;
    while (kIOReturnSuccess == interface->dequeueOutputPackets(1, &m))
    {
        if (outputPacket(m, NULL) != kIOReturnOutputSuccess || ifq_is_oactive(&ifp->if_snd))
            return kIOReturnNoResources;
    }
    return kIOReturnSuccess;
#endif
}

IOReturn AirportItlwm::networkInterfaceNotification(IONetworkInterface *interface, uint32_t type,
                                                    void *argument)
{
    XYLog("%s\n", __FUNCTION__);
    return kIOReturnSuccess;
}
#endif

extern const char *hexdump(uint8_t *buf, size_t len);

#ifdef AIRPORT_WCL
UInt32 AirportItlwm::outputPacket(mbuf_t m, void *param)
{
    IOReturn status =
        _fCommandGate ? _fCommandGate->runAction(outputPacketGated, m) : kIOReturnNotReady;
    if (status != kIOReturnOutputSuccess && status != kIOReturnOutputDropped)
    {
        if (m && mbuf_type(m) != MBUF_TYPE_FREE)
            freePacket(m);
        return kIOReturnOutputDropped;
    }
    return status;
}

IOReturn AirportItlwm::outputPacketGated(OSObject *owner, void *arg0, void *, void *, void *)
{
    auto self = static_cast<AirportItlwm *>(owner);
    UInt32 status = self->enqueuePacket(static_cast<mbuf_t>(arg0));
    auto ifp = &self->fHalService->get80211Controller()->ic_ac.ac_if;
    if (ifp->if_snd.queue)
        (*ifp->if_start)(ifp);
    return status;
}

UInt32 AirportItlwm::enqueuePacket(mbuf_t m)
{
    auto ic = fHalService->get80211Controller();
    auto ifp = &ic->ic_ac.ac_if;
    if (ic->ic_state == IEEE80211_S_RUN && ifp->if_snd.queue && m &&
        mbuf_type(m) != MBUF_TYPE_FREE && (mbuf_flags(m) & MBUF_PKTHDR) &&
        ifp->if_snd.queue->lockEnqueue(m))
        return kIOReturnOutputSuccess;
    if (ifp->netStat)
        ++ifp->netStat->outputErrors;
    if (m && mbuf_type(m) != MBUF_TYPE_FREE)
        freePacket(m);
    return kIOReturnOutputDropped;
}
#else
UInt32 AirportItlwm::outputPacket(mbuf_t m, void *param)
{
    //    XYLog("%s\n", __FUNCTION__);
    IOReturn ret = kIOReturnOutputSuccess;
    struct _ifnet *ifp = &fHalService->get80211Controller()->ic_ac.ac_if;

    if (fHalService->get80211Controller()->ic_state != IEEE80211_S_RUN || ifp->if_snd.queue == NULL)
    {
        if (m && mbuf_type(m) != MBUF_TYPE_FREE)
            freePacket(m);
        return kIOReturnOutputDropped;
    }
    // Every bad packet returns here (audit D04): old checks only logged and continued, so a null
    // mbuf was dereferenced and a freed mbuf enqueued. The EAPOL hex dump is also gone; it wrote
    // the handshake, including the encrypted group key, to the log (and AWDL_Log with
    // -awdllog, audit HL02).
    if (m == NULL)
    {
        if (ifp->netStat)
            ifp->netStat->outputErrors++;
        return kIOReturnOutputDropped;
    }
    if (mbuf_type(m) == MBUF_TYPE_FREE)
    {
        if (ifp->netStat)
            ifp->netStat->outputErrors++;
        return kIOReturnOutputDropped;
    }
    if (!(mbuf_flags(m) & MBUF_PKTHDR))
    {
        if (ifp->netStat)
            ifp->netStat->outputErrors++;
        freePacket(m);
        return kIOReturnOutputDropped;
    }
    if (!ifp->if_snd.queue->lockEnqueue(m))
    {
        freePacket(m);
        ret = kIOReturnOutputDropped;
    }
    (*ifp->if_start)(ifp);
    return ret;
}
#endif

const OSString *AirportItlwm::newVendorString() const
{
    return OSString::withCString("Apple");
}

const OSString *AirportItlwm::newModelString() const
{
    return OSString::withCString(fHalService->getDriverInfo()->getFirmwareName());
}

IOReturn AirportItlwm::getHardwareAddress(IOEthernetAddress *addrP)
{
    if (IEEE80211_ADDR_EQ(etheranyaddr, fHalService->get80211Controller()->ic_myaddr))
        return kIOReturnError;
    else
    {
        IEEE80211_ADDR_COPY(addrP, fHalService->get80211Controller()->ic_myaddr);
        return kIOReturnSuccess;
    }
}

IOReturn AirportItlwm::setHardwareAddress(const void *addrP, UInt32 addrBytes)
{
    if (!fNetIf || !addrP)
        return kIOReturnError;
#ifdef AIRPORT_WCL
    const UInt8 *address = static_cast<const UInt8 *>(addrP);
    auto ic = fHalService->get80211Controller();
    bool initializing = (ic->ic_if.if_flags & IFF_UP) && !(ic->ic_if.if_flags & IFF_RUNNING);
    auto update = AirportWCL::planMacUpdate(ic->ic_myaddr, address, addrBytes, initializing);
    itlWCLTrace('m', 0, uint32_t(update), (ic->ic_if.if_flags & IFF_RUNNING) ? 1 : 0);
    if (update == AirportWCL::MacUpdate::Invalid)
        return kIOReturnBadArgument;
    if (update == AirportWCL::MacUpdate::Busy)
    {
        return kIOReturnBusy;
    }
    if (!bsdInterface || !bsdInterface->getIfnet())
        return kIOReturnNotReady;
    // WCL calls this directly, bypassing IOEthernetInterface's normal MAC ioctl.
    // Update the BSD address used by DHCP/ARP as well as the firmware address.
    errno_t error = ifnet_set_lladdr(bsdInterface->getIfnet(), address, addrBytes);
    if (error)
        return kIOReturnError;
    ITL_DIAG(bsdInterface->setProperty(kIOMACAddress, const_cast<UInt8 *>(address), addrBytes));
    // WCL replays the current address after every driver-available notification.
    // Keep BSD synchronized, but do not restart firmware for a replay.
    if (update == AirportWCL::MacUpdate::Unchanged)
    {
        return kIOReturnSuccess;
    }
#endif
    if_setlladdr(&fHalService->get80211Controller()->ic_ac.ac_if, (const UInt8 *)addrP);
#ifdef AIRPORT_WCL
    if (ic->ic_if.if_flags & IFF_RUNNING)
    {
        ic->ic_wcl_mac_reconfig = true;
#else
    if (fHalService->get80211Controller()->ic_state > IEEE80211_S_INIT)
    {
#endif
        fHalService->disable(bsdInterface);
        fHalService->enable(bsdInterface);
    }
    return kIOReturnSuccess;
}

UInt32 AirportItlwm::getFeatures() const
{
    return fHalService->getDriverInfo()->supportedFeatures();
}

IOReturn AirportItlwm::setPromiscuousMode(IOEnetPromiscuousMode mode)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwm::setMulticastMode(IOEnetMulticastMode mode)
{
    return kIOReturnSuccess;
}

IOReturn AirportItlwm::setMulticastList(IOEthernetAddress *addr, UInt32 len)
{
    return fHalService->getDriverController()->setMulticastList(addr, len);
}

IOReturn AirportItlwm::getPacketFilters(const OSSymbol *group, UInt32 *filters) const
{
    IOReturn rtn = kIOReturnSuccess;
    if (group == gIOEthernetWakeOnLANFilterGroup && magicPacketSupported)
        *filters = kIOEthernetWakeOnMagicPacket;
    else if (group == gIONetworkFilterGroup)
        *filters = kIOPacketFilterMulticast | kIOPacketFilterPromiscuous;
    else
        rtn = IOEthernetController::getPacketFilters(group, filters);
    return rtn;
}

SInt32 AirportItlwm::enableFeature(IO80211FeatureCode code, void *data)
{
    if (code == kIO80211Feature80211n)
    {
        return 0;
    }
    return 102;
}

bool AirportItlwm::getLogPipes(CCPipe **logPipe, CCPipe **eventPipe, CCPipe **snapshotsPipe)
{
    bool ret = false;
    if (logPipe)
    {
        *logPipe = driverLogPipe;
        ret = true;
    }
    if (eventPipe)
    {
        *eventPipe = driverDataPathPipe;
        ret = true;
    }
    if (snapshotsPipe)
    {
        *snapshotsPipe = driverSnapshotsPipe;
        ret = true;
    }
    return ret;
}

#define APPLE80211_CAPA_AWDL_FEATURE_AUTO_UNLOCK 0x00000004
#define APPLE80211_CAPA_AWDL_FEATURE_WOW 0x00000080

IOReturn AirportItlwm::getCARD_CAPABILITIES(OSObject *object, struct apple80211_capability_data *cd)
{
    if (!cd || !fHalService) // audit P-A07
        return kIOReturnBadArgument;
    uint32_t caps = fHalService->get80211Controller()->ic_caps;
    memset(cd, 0, sizeof(struct apple80211_capability_data));

    if (caps & IEEE80211_C_WEP)
        cd->capabilities[0] |= 1 << APPLE80211_CAP_WEP;
    if (caps & IEEE80211_C_RSN)
        cd->capabilities[0] |= 1 << APPLE80211_CAP_TKIP | 1 << APPLE80211_CAP_AES_CCM;
    // Disable not implemented capabilities
    // if (caps & IEEE80211_C_PMGT)
    //     cd->capabilities[0] |= 1 << APPLE80211_CAP_PMGT;
    // if (caps & IEEE80211_C_IBSS)
    //     cd->capabilities[0] |= 1 << APPLE80211_CAP_IBSS;
    // if (caps & IEEE80211_C_HOSTAP)
    //     cd->capabilities[0] |= 1 << APPLE80211_CAP_HOSTAP;
    // AES not enabled, like on Apple cards

    if (caps & IEEE80211_C_SHSLOT)
        cd->capabilities[1] |= 1 << (APPLE80211_CAP_SHSLOT - 8);
    if (caps & IEEE80211_C_SHPREAMBLE)
        cd->capabilities[1] |= 1 << (APPLE80211_CAP_SHPREAMBLE - 8);
    if (caps & IEEE80211_C_RSN)
        cd->capabilities[1] |= 1 << (APPLE80211_CAP_WPA1 - 8) | 1 << (APPLE80211_CAP_WPA2 - 8) |
                               1 << (APPLE80211_CAP_TKIPMIC - 8);
    // Disable not implemented capabilities
    // if (caps & IEEE80211_C_TXPMGT)
    //     cd->capabilities[1] |= 1 << (APPLE80211_CAP_TXPMGT - 8);
    // if (caps & IEEE80211_C_MONITOR)
    //     cd->capabilities[1] |= 1 << (APPLE80211_CAP_MONITOR - 8);
    // WPA not enabled, like on Apple cards

    cd->version = APPLE80211_VERSION;
#ifdef AIRPORT_WCL
    // WPA2 can use TKIP for group traffic even when unicast uses CCMP.
    // net80211 handles TKIP/MIC in software; hiding it makes Apple80211
    // reject these networks before it submits an association request.
    cd->capabilities[0] =
        (caps & IEEE80211_C_RSN) ? (1 << APPLE80211_CAP_AES_CCM) | (1 << APPLE80211_CAP_TKIP) : 0;
    cd->capabilities[1] &= ~(1 << (APPLE80211_CAP_WPA1 - 8));
    cd->capabilities[5] = 0x40; // Scan completion events.
    /* Advertise SAE only under -awdlwpa3; Apple80211Associate2 filters SAE by MFP + SAE bits. */
    if (fHalService->get80211Controller()->ic_wpa3)
    {
        cd->capabilities[6] |= 0x01;
        /* WCL needs capability byte 9 bit 3 for SAE; airportd rejects without it. */
        cd->capabilities[9] |= 0x08;
    }
    // On Tahoe, wifip2pd checks raw capability byte 4, bit 0 before requesting
    // an AWDL interface (25G241, 0x1000483b5). Expose it only during bring-up.
    if (awdlInterfaceTest)
    {
        cd->capabilities[4] |= 0x01;
        // Native configureValidAWDLChannels checks capability byte 3 bit 5
        // (25G241, 0xffffff80021cab1e). Report physical supported bands from the
        // HAL channel table; this neither promises concurrent operation nor
        // relaxes regulatory/passive restrictions on those channels.
        auto *ic = fHalService->get80211Controller();
        bool band2 = false, band5 = false;
        for (unsigned i = 0; i <= IEEE80211_CHAN_MAX; ++i)
        {
            if (!ic->ic_channels[i].ic_freq)
                continue;
            band2 |= (ic->ic_channels[i].ic_flags & IEEE80211_CHAN_2GHZ) != 0;
            band5 |= (ic->ic_channels[i].ic_flags & IEEE80211_CHAN_5GHZ) != 0;
        }
        if (band2 && band5)
            cd->capabilities[3] |= 0x20;
    }
    cd->capabilities[2] = (1 << (APPLE80211_CAP_WME - 16)) |
                          (1 << (APPLE80211_CAP_SHORT_GI_40MHZ - 16)) |
                          (1 << (APPLE80211_CAP_SHORT_GI_20MHZ - 16));
    /*
     * Apple80211Scan requires byte 2 bit 6 before it permits non-basic scan
     * types such as a directed personal-hotspot scan; without it userspace
     * rejects the request with -3903 before the driver runs.
     *
     * Byte 9 bit 1 selects the single SCAN_REQ route. Without it the request
     * becomes SCAN_REQ_MULTIPLE, which has no handler in Tahoe's routing
     * tables and fails with errno 102 (EOPNOTSUPP) before reaching us.
     */
    cd->capabilities[2] |= 0x40;
    cd->capabilities[8] |= 0x01;
    cd->capabilities[9] |= 0x02;
    // Tahoe WCLDeviceConfiguration::isHeSupported reads byte 17, bit 7.
    // WCL uses this capability together with the BSS HE IE for PHY reporting.
    if (caps & IEEE80211_C_HE)
        cd->capabilities[17] |= 0x80;
#else
    cd->capabilities[2] = 0xFF; // BURST, WME, SHORT_GI_40MHZ, SHORT_GI_20MHZ, WOW, TSN, ?, ?
    cd->capabilities[3] = 0x2B;
    cd->capabilities[5] = 0x40;
    cd->capabilities[6] = (
        //                           1 |    //MFP capable
        0x8 | 0x4 | 0x80);
    *(uint16_t *)&cd->capabilities[8] = 0x201;

    if (awdlInterfaceTest)
    {
        cd->capabilities[4] |= 0x01;
    }
    //
    //    cd->capabilities[2] |= 0x10;
    //    cd->capabilities[5] |= 0x1;
    //
    //    cd->capabilities[2] |= 0x2;
    //
    //    cd->capabilities[3] |= 0x20;
    //
    //    cd->capabilities[0] |= 0x80;
    //
    //    cd->capabilities[3] |= 0x80;
    //    cd->capabilities[4] |= 0x4;
    //
    //    cd->capabilities[4] |= 0x1;
    //    cd->capabilities[3] |= 0x1;
    //    cd->capabilities[6] |= 0x8;
    //
    //    cd->capabilities[3] |= 3;
    //    cd->capabilities[4] |= 2;
    //    cd->capabilities[6] |= 0x10;
    //    cd->capabilities[5] |= 0x20;
    //    cd->capabilities[5] |= 0x80;
    //
    //    if (cd->capabilities[6] & 0x20) {
    //        cd->capabilities[2] |= 8;
    //    }
    //    cd->capabilities[5] |= 8;
    //    cd->capabilities[8] |= 2;
    //
    //    cd->capabilities[11] |= (2 | 4 | 8 | 0x10 | 0x20 | 0x40 | 0x80);

#endif
    return kIOReturnSuccess;
}

IOReturn AirportItlwm::getDRIVER_VERSION(OSObject *object, struct apple80211_version_data *hv)
{
    if (!hv)
        return kIOReturnError;
    hv->version = APPLE80211_VERSION;
    snprintf(hv->string, sizeof(hv->string), "itlwm: %s%s fw: %s", AWDL_VERSION, GIT_COMMIT,
             fHalService->getDriverInfo()->getFirmwareVersion());
    hv->string_len = strlen(hv->string);
    return kIOReturnSuccess;
}

IOReturn AirportItlwm::getHARDWARE_VERSION(OSObject *object, struct apple80211_version_data *hv)
{
    if (!hv)
        return kIOReturnError;
    if (!fHalService)
        return kIOReturnNotReady;
    hv->version = APPLE80211_VERSION;
    // Terminated, and the reported length never exceeds the copied amount (audit P-A07).
    const char *firmware = fHalService->getDriverInfo()->getFirmwareVersion();
    memset(hv->string, 0, sizeof(hv->string));
    strlcpy(hv->string, firmware ? firmware : "", sizeof(hv->string));
    hv->string_len = (u_int16_t)strnlen(hv->string, sizeof(hv->string) - 1);
    return kIOReturnSuccess;
}

IOReturn AirportItlwm::getCOUNTRY_CODE(OSObject *object, struct apple80211_country_code_data *cd)
{
    char user_override_cc[3];
    const char *cc_fw = fHalService->getDriverInfo()->getFirmwareCountryCode();

    if (!cd)
        return kIOReturnError;
    cd->version = APPLE80211_VERSION;
    memset(user_override_cc, 0, sizeof(user_override_cc));
    PE_parse_boot_argn("itlwm_cc", user_override_cc, 3);
    /* user_override_cc > firmware_cc > geo_location_cc */
    strncpy((char *)cd->cc,
            user_override_cc[0]
                ? user_override_cc
                : ((cc_fw[0] == 'Z' && cc_fw[1] == 'Z' && geo_location_cc[0]) ? geo_location_cc
                                                                              : cc_fw),
            sizeof(cd->cc));
    return kIOReturnSuccess;
}

IOReturn AirportItlwm::setCOUNTRY_CODE(OSObject *object, struct apple80211_country_code_data *data)
{
#ifdef AIRPORT_WCL
    if (!data)
        return kIOReturnBadArgument;
    if (data->cc[0] != 'x' && data->cc[0] != 'X' &&
        memcmp(geo_location_cc, data->cc, sizeof(geo_location_cc)) != 0)
    {
        memcpy(geo_location_cc, data->cc, sizeof(geo_location_cc));
        if (fNetIf)
            static_cast<AirportItlwmSkywalkInterface *>(fNetIf)->handleWCLEvent(
                IEEE80211_EVT_COUNTRY_CODE_UPDATE, nullptr);
    }
#else
    XYLog("%s cc=%s\n", __FUNCTION__, data->cc);
    if (data && data->cc[0] != 120 && data->cc[0] != 88)
    {
        memcpy(geo_location_cc, data->cc, sizeof(geo_location_cc));
        fNetIf->postMessage(APPLE80211_M_COUNTRY_CODE_CHANGED, NULL, 0, 0);
    }
#endif
    return kIOReturnSuccess;
}

IOReturn AirportItlwm::getPOWER(OSObject *object, struct apple80211_power_data *pd)
{
    if (!pd)
        return kIOReturnError;
    pd->version = APPLE80211_VERSION;
    pd->num_radios = 4;
    pd->power_state[0] = power_state;
    pd->power_state[1] = power_state;
    pd->power_state[2] = power_state;
    pd->power_state[3] = power_state;
    return kIOReturnSuccess;
}

IOReturn AirportItlwm::setPOWER(OSObject *object, struct apple80211_power_data *pd)
{
#ifdef AIRPORT_WCL
    if (!pd)
        return kIOReturnError;
    IOLog("itlwm: setPOWER: num_radios[%d]  power_state(0:%u  1:%u  2:%u  3:%u)\n", pd->num_radios,
          pd->power_state[0], pd->power_state[1], pd->power_state[2], pd->power_state[3]);
    if (pd->num_radios > 0)
    {
        bool isRunning =
            (fHalService->get80211Controller()->ic_ac.ac_if.if_flags & IFF_RUNNING) != 0;
        if (pd->power_state[0] == 0)
        {
            fHalService->get80211Controller()->ic_wcl_mac_reconfig = false;
            enableAwaitingPowerOn = false;
            changePowerStateToPriv(kPowerStateOff);
            if (fHalService->get80211Controller()->ic_ac.ac_if.if_flags & (IFF_UP | IFF_RUNNING))
            {
                net80211_ifstats(fHalService->get80211Controller());
                disableAdapter(bsdInterface);
            }
        }
        else
        {
            changePowerStateToPriv(kPowerStateOn);
            if (!isRunning)
                enableAdapterWhenPowered();
        }
        power_state = (pd->power_state[0]);
    }

    return kIOReturnSuccess;
#else
    if (!pd)
        return kIOReturnError;
    IOLog("itlwm: setPOWER: num_radios[%d]  power_state(0:%u  1:%u  2:%u  3:%u)\n", pd->num_radios,
          pd->power_state[0], pd->power_state[1], pd->power_state[2], pd->power_state[3]);
    if (pd->num_radios > 0)
    {
        bool isRunning =
            (fHalService->get80211Controller()->ic_ac.ac_if.if_flags & (IFF_UP | IFF_RUNNING)) != 0;
        if (pd->power_state[0] == 0)
        {
            enableAwaitingPowerOn = false;
            changePowerStateToPriv(1);
            if (isRunning)
            {
                net80211_ifstats(fHalService->get80211Controller());
                disableAdapter(bsdInterface);
            }
        }
        else
        {
            changePowerStateToPriv(2);
            if (!isRunning)
                enableAdapterWhenPowered();
        }
        power_state = (pd->power_state[0]);
    }

    return kIOReturnSuccess;
#endif
}

// XYLog reaches only the serial console on a normal boot, so requests landing in these unsupported
// entries are also counted in the registry as one snapshot: entry, command, known direction, and
// count. Payloads are not read, so these entries carry no length or type. (Selector 127, AW AP
// alignment, does not arrive here on 25G241; IO80211Family's internal set table routes it to its
// own stub.)
static void noteUnhandledRequest(IOService *owner, const char *entry, unsigned cmd,
                                 unsigned request)
{
    if (ml_at_interrupt_context())
        return;
    static volatile SInt32 count;
    const SInt32 n = OSIncrementAtomic(&count) + 1;
    char snapshot[96];
    snprintf(snapshot, sizeof(snapshot), "%s cmd %u request %u count %d", entry, cmd, request,
             int(n));
    ITL_DIAG(owner->setProperty("ItlwmUnhandledRequest", snapshot));
}

SInt32 AirportItlwm::apple80211_ioctl(IO80211SkywalkInterface *interface, unsigned long cmd,
                                      void *data, bool b1, bool b2)
{
    if (!ml_at_interrupt_context())
        XYLog("%s cmd: %s b1: %d b2: %d\n", __FUNCTION__,
              convertApple80211IOCTLToString((unsigned int)cmd), b1, b2);
#ifdef AIRPORT_WCL
    noteUnhandledRequest(this, "ioctl", unsigned(cmd), 0);
    return kIOReturnUnsupported;
#else
    return super::apple80211_ioctl(interface, cmd, data, b1, b2);
#endif
}

SInt32 AirportItlwm::apple80211SkywalkRequest(UInt request, int cmd,
                                              IO80211SkywalkInterface *interface, void *data)
{
    if (!ml_at_interrupt_context())
        XYLog("%s 1 cmd: %s request: %d\n", __FUNCTION__, convertApple80211IOCTLToString(cmd),
              request);
    noteUnhandledRequest(this, "skywalk1", unsigned(cmd), request);
    return kIOReturnUnsupported;
}

SInt32 AirportItlwm::apple80211SkywalkRequest(UInt request, int cmd,
                                              IO80211SkywalkInterface *interface, void *data,
                                              void *)
{
    if (!ml_at_interrupt_context())
        XYLog("%s 2 cmd: %s request: %d\n", __FUNCTION__, convertApple80211IOCTLToString(cmd),
              request);
    noteUnhandledRequest(this, "skywalk2", unsigned(cmd), request);
    return kIOReturnUnsupported;
}

IOReturn AirportItlwm::enableAdapter(IONetworkInterface *netif)
{
    // Called by Apple's power requests; after a failed start or stop these no longer exist (audit
    // D05).
    if (!fHalService || !watchdogTimer)
        return kIOReturnNotReady;
#ifdef AIRPORT_WCL
    IOReturn status = fHalService->enable(netif);
    if (status != kIOReturnSuccess)
        return status;
#else
    fHalService->enable(netif);
#endif
    watchdogTimer->setTimeoutMS(kWatchDogTimerPeriod);
    watchdogTimer->enable();
    return kIOReturnSuccess;
}

void AirportItlwm::disableAdapter(IONetworkInterface *netif)
{
    if (watchdogTimer)
    { // audit D05
        watchdogTimer->cancelTimeout();
        watchdogTimer->disable();
    }
    if (fHalService)
        fHalService->disable(netif);
}

IOReturn AirportItlwm::tsleepHandler(OSObject *owner, void *arg0, void *arg1, void *arg2,
                                     void *arg3)
{
    AirportItlwm *dev = OSDynamicCast(AirportItlwm, owner);
    if (dev == 0)
        return kIOReturnError;

    if (arg1 == 0)
    {
        if (_fCommandGate->commandSleep(arg0, THREAD_INTERRUPTIBLE) == THREAD_AWAKENED)
            return kIOReturnSuccess;
        else
            return kIOReturnTimeout;
    }
    else
    {
        AbsoluteTime deadline;
        clock_interval_to_deadline((*(int *)arg1), kNanosecondScale,
                                   reinterpret_cast<uint64_t *>(&deadline));
        if (_fCommandGate->commandSleep(arg0, deadline, THREAD_INTERRUPTIBLE) == THREAD_AWAKENED)
            return kIOReturnSuccess;
        else
            return kIOReturnTimeout;
    }
}

bool AirportItlwm::initPCIPowerManagment(IOPCIDevice *provider)
{
    UInt16 reg16;

    reg16 = provider->configRead16(kIOPCIConfigCommand);

    reg16 |= (kIOPCICommandBusMaster | kIOPCICommandMemorySpace | kIOPCICommandMemWrInvalidate);

    reg16 &= ~kIOPCICommandIOSpace; // disable I/O space

    provider->configWrite16(kIOPCIConfigCommand, reg16);
    provider->findPCICapability(kIOPCIPowerManagementCapability, &pmPCICapPtr);
    if (pmPCICapPtr)
    {
        UInt16 pciPMCReg = provider->configRead32(pmPCICapPtr) >> 16;
        if (pciPMCReg & kPCIPMCPMESupportFromD3Cold)
            magicPacketSupported = true;
        provider->configWrite16((pmPCICapPtr + 4), 0x8000);
        IOSleep(10);
    }
    return true;
}

static IOPMPowerState powerStateArray[kPowerStateCount] = {
    {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {1, kIOPMDeviceUsable, kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0}};

void AirportItlwm::unregistPM()
{
    // A pending call would run after stop against a command gate that no longer exists. Cancel it,
    // or wait for an already-running call, then drop the reference setPowerState took.
    if (powerOffThreadCall)
    {
        if (thread_call_cancel_wait(powerOffThreadCall))
            release();
        thread_call_free(powerOffThreadCall);
        powerOffThreadCall = NULL;
    }
    if (powerOnThreadCall)
    {
        if (thread_call_cancel_wait(powerOnThreadCall))
            release();
        thread_call_free(powerOnThreadCall);
        powerOnThreadCall = NULL;
    }
}

IOReturn AirportItlwm::setPowerState(unsigned long powerStateOrdinal, IOService *policyMaker)
{
    IOReturn result = IOPMAckImplied;

    if (pmPowerState == powerStateOrdinal)
        return result;
    switch (powerStateOrdinal)
    {
    case kPowerStateOff:
        if (powerOffThreadCall)
        {
            retain();
            if (thread_call_enter(powerOffThreadCall))
                release();
            result = 5000000;
        }
        break;
    case kPowerStateOn:
        if (powerOnThreadCall)
        {
            retain();
            if (thread_call_enter(powerOnThreadCall))
                release();
            result = 5000000;
        }
        break;

    default:
        break;
    }
    return result;
}

IOReturn AirportItlwm::setWakeOnMagicPacket(bool active)
{
    magicPacketEnabled = active;
    return kIOReturnSuccess;
}

static void handleSetPowerStateOff(thread_call_param_t param0, thread_call_param_t param1)
{
    AirportItlwm *self = (AirportItlwm *)param0;

    if (param1 == 0)
    {
        self->getCommandGate()->runAction((IOCommandGate::Action)handleSetPowerStateOff, (void *)1);
    }
    else
    {
        self->setPowerStateOff();
        self->release();
    }
}

static void handleSetPowerStateOn(thread_call_param_t param0, thread_call_param_t param1)
{
    AirportItlwm *self = (AirportItlwm *)param0;

    if (param1 == 0)
    {
        self->getCommandGate()->runAction((IOCommandGate::Action)handleSetPowerStateOn, (void *)1);
    }
    else
    {
        self->setPowerStateOn();
        self->release();
    }
}

IOReturn AirportItlwm::registerWithPolicyMaker(IOService *policyMaker)
{
    IOReturn ret;

    pmPowerState = kPowerStateOn;
    pmPolicyMaker = policyMaker;

    powerOffThreadCall =
        thread_call_allocate((thread_call_func_t)handleSetPowerStateOff, (thread_call_param_t)this);
    powerOnThreadCall =
        thread_call_allocate((thread_call_func_t)handleSetPowerStateOn, (thread_call_param_t)this);
    ret = pmPolicyMaker->registerPowerDriver(this, powerStateArray, kPowerStateCount);
    return ret;
}

void AirportItlwm::setPowerStateOff()
{
    XYLog("%s\n", __FUNCTION__);
    pmPowerState = kPowerStateOff;
    enableAwaitingPowerOn = false;
    disableAdapter(bsdInterface);
    pmPolicyMaker->acknowledgeSetPowerState();
}

void AirportItlwm::setPowerStateOn()
{
    XYLog("%s\n", __FUNCTION__);
    pmPowerState = kPowerStateOn;
    pmPolicyMaker->acknowledgeSetPowerState();
    // Wi-Fi was requested while the card was off (#38); start it now that power is on.
    if (enableAwaitingPowerOn && power_state)
    {
        enableAwaitingPowerOn = false;
        XYLog("%s: starting the deferred Wi-Fi enable\n", __FUNCTION__);
        enableAdapter(bsdInterface);
    }
}

// #38: on a full wake macOS may request Wi-Fi (setPOWER or interface enable) a few milliseconds
// before the power manager turns the card back on (setPowerStateOn). The card then reads all-ones,
// initialization fails, nothing retries, and Wi-Fi stays off until toggled. While the
// power state is off, record the request instead and start the adapter in setPowerStateOn. A
// power-off or Wi-Fi-off request in between clears it, so a dark wake never starts Wi-Fi. Before
// power management is registered there is no state to wait for, so Wi-Fi starts immediately, as
// before.
void AirportItlwm::enableAdapterWhenPowered()
{
    if (pmPolicyMaker && pmPowerState != kPowerStateOn)
    {
        enableAwaitingPowerOn = true;
        ITL_DIAG(setProperty("ItlwmEnableDeferrals", ++enableDeferrals, 32));
        XYLog("%s: power is off, starting Wi-Fi once it's on\n", __FUNCTION__);
        return;
    }
    enableAwaitingPowerOn = false;
    enableAdapter(bsdInterface);
}

#if defined(ITL_AWDL_LLW)
#include "AirportLLWInterface.cpp"
#endif
