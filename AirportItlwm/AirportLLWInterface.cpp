// llw0, the low latency companion of awdl0. See AirportLLWInterface.hpp for what it is and where the sequence
// comes from.

#include "AirportItlwmV2.hpp"
#include "AirportLLWInterface.hpp"
#include <kern/thread_call.h>

#if defined(ITL_AWDL_LLW)
#include "AirportAWDLInterface.hpp"
#include <Airport/IOSkywalkPacketView.h>

OSDefineMetaClassAndStructors(ItlLLWInterface, IO80211InfraProtocol)

// Family functions the reconstructed headers don't declare. Each is an exported symbol of IO80211Family on
// macOS 26 (checked with tools/abi/kc_carve.py and nm), and each is called the way Apple's driver calls it.
extern "C" void itlLLWSetLowLatencyEnabled(IO80211SkywalkInterface *, bool)
    __asm__("__ZN23IO80211SkywalkInterface20setLowLatencyEnabledEb");
extern "C" void itlLLWSetParentInterface(IO80211SkywalkInterface *, IO80211VirtualInterface *)
    __asm__("__ZN23IO80211SkywalkInterface18setParentInterfaceEP23IO80211VirtualInterface");
extern "C" void itlLLWSetCompanion(IO80211VirtualInterface *, IO80211SkywalkInterface *)
    __asm__("__ZN23IO80211VirtualInterface38setCompanionLowLatencySkywalkInterfaceEP23IO80211SkywalkInterface");
extern "C" void itlLLWSetCompanionInterfaceId(IO80211SkywalkInterface *, unsigned int)
    __asm__("__ZN23IO80211SkywalkInterface23setCompanionInterfaceIdEj");
extern "C" unsigned int itlLLWGetInterfaceId(IO80211SkywalkInterface *)
    __asm__("__ZN23IO80211SkywalkInterface14getInterfaceIdEv");
extern "C" void itlLLWSetInitMacAddress(IO80211SkywalkInterface *, ether_addr *)
    __asm__("__ZN23IO80211SkywalkInterface17setInitMacAddressER10ether_addr");
extern "C" const char *itlLLWGetBSDName(IO80211SkywalkInterface *)
    __asm__("__ZN23IO80211SkywalkInterface10getBSDNameEv");
// The AWDL peer manager is reached from awdl0, the parent of this companion. Its realtime-group
// flag is the one IO80211AWDLPeerManager::realTimeDataModeRequired() reads before it lets
// setScheduleState remap Data to RealTimeData (macOS 26, 0xffffff80021e08d8 and 0xffffff80021d8690).
extern "C" void *itlLLWGetPeerManager(IO80211SkywalkInterface *)
    __asm__("__ZN23IO80211SkywalkInterface14getPeerManagerEv");
extern "C" void itlLLWSetRealTimeGroupState(void *, bool)
    __asm__("__ZN22IO80211AWDLPeerManager29setRealTimeGroupRealTimeStateEb");
extern "C" void itlLLWSetDataActiveRealTimePeer(void *, bool)
    __asm__("__ZN22IO80211AWDLPeerManager34setDataActiveWithRealTimeGroupPeerEb");
extern "C" void *itlLLWFindPeer(void *, const uint8_t *)
    __asm__("__ZN18IO80211PeerManager8findPeerEPh");
extern "C" IOReturn itlLLWSetPeerTrafficRegistration(void *, void *)
    __asm__("__ZN22IO80211AWDLPeerManager30setAwdlPeerTrafficRegistrationEP41apple80211_awdl_peer_traffic_registration");
extern "C" IOReturn itlLLWSendRealTimeUMI(void *, void *, uint32_t, uint32_t)
    __asm__("__ZN22IO80211AWDLPeerManager15sendRealTimeUMIEP15IO80211AWDLPeerjj");

// apple80211_awdl_peer_traffic_registration, as IO80211Family reads it on macOS 26. The family
// passes this pointer straight to setAwdlPeerTrafficRegistration; the layout below matches the
// native structure (0xb8 bytes, version at +0x0, name at +0x10, active at +0xa8, flags at +0xac).
struct RtgRegistration {
    uint32_t version;
    uint8_t addr[6];
    uint16_t reserved0;
    uint32_t name_len;
    char name[128];
    uint8_t reserved1[0x18];
    uint32_t active;
    uint8_t reserved2[12];
} __attribute__((packed));
static_assert(sizeof(RtgRegistration) == 0xb8, "rtg registration layout");
extern volatile uint32_t awdlRxParseBad, awdlRxNotOurs, awdlRxSelf, awdlRxAllocFail,
    awdlRxPrepFail, awdlRxCopyFail, awdlRxQueueFail, awdlRxDelivered, awdlRxDisabled,
    awdlRxMetaOther;

// Apple's values for this interface (AppleBCMWLANProximityInterface::setCOMPANION_SKYWALK_IF_CREATE, macOS 26).
static constexpr unsigned int kLowLatencyRole = 2;
static constexpr unsigned int kLowLatencyInterfaceId = 9;

static uint64_t llwNowNs()
{
    uint64_t uptime = 0, ns = 0;
    clock_get_uptime(&uptime);
    absolutetime_to_nanoseconds(uptime, &ns);
    return ns;
}

// Read-only sidecar-state snapshot. Native IO80211AWDLPeerManager keeps the
// sidecar peer at manager+0x20 -> +0x40c8 and the sidecar flag at +0x3f32.
// This never writes anything; it only tells us whether llw bring-up is the
// point where native fills those fields.
static void llwLogSideCarState(const char *tag, void *peerManager, IO80211Controller *controller)
{
#if ITL_DIAG_ENABLED

    char value[256];
    char key[64];
    snprintf(key, sizeof(key), "ItlwmLLWSideCar_%s", tag);
    if (peerManager == nullptr) {
        snprintf(value, sizeof(value), "peerManager=null");
        if (controller) {
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarLast", value);
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarPrePost", value);
            controller->setProperty(key, value);
        }
        return;
    }
    uint8_t *base = *reinterpret_cast<uint8_t **>(
        reinterpret_cast<uint8_t *>(peerManager) + 0x20);
    if (base == nullptr) {
        snprintf(value, sizeof(value), "base=null");
        if (controller) {
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarLast", value);
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarPrePost", value);
            controller->setProperty(key, value);
        }
        return;
    }
    void *sidecarPeer = *reinterpret_cast<void **>(base + 0x40c8);
    const uint8_t sidecarFlag = base[0x3f32];
    const uint8_t realtimeFlag = base[0xfba2];
    if (sidecarPeer == nullptr) {
        snprintf(value, sizeof(value),
                 "flag3f32=%u realtimeFba2=%u peer=null", sidecarFlag, realtimeFlag);
        if (controller) {
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarLast", value);
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarPrePost", value);
            controller->setProperty(key, value);
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarFlag", sidecarFlag, 8);
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarRealtime", realtimeFlag, 8);
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarPeerMAC", "none");
        }
        return;
    }
    uint8_t *peerBase = *reinterpret_cast<uint8_t **>(
        reinterpret_cast<uint8_t *>(sidecarPeer) + 0x20);
    if (peerBase == nullptr) {
        snprintf(value, sizeof(value),
                 "flag3f32=%u realtimeFba2=%u peer=%p peerBase=null",
                 sidecarFlag, realtimeFlag, sidecarPeer);
        if (controller) {
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarLast", value);
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarPrePost", value);
            controller->setProperty(key, value);
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarFlag", sidecarFlag, 8);
            ITL_DIAG_PROP(controller, "ItlwmLLWSideCarRealtime", realtimeFlag, 8);
        }
        return;
    }
    snprintf(value, sizeof(value),
             "flag3f32=%u realtimeFba2=%u peer=%p cap49=%u "
             "mac10=%02x:%02x:%02x:%02x:%02x:%02x mac18=%02x:%02x:%02x:%02x:%02x:%02x",
             sidecarFlag, realtimeFlag, sidecarPeer, peerBase[0x49],
             peerBase[0x10], peerBase[0x11], peerBase[0x12],
             peerBase[0x13], peerBase[0x14], peerBase[0x15],
             peerBase[0x18], peerBase[0x19], peerBase[0x1a],
             peerBase[0x1b], peerBase[0x1c], peerBase[0x1d]);
    if (controller) {
        char mac[32];
        snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                 peerBase[0x10], peerBase[0x11], peerBase[0x12],
                 peerBase[0x13], peerBase[0x14], peerBase[0x15]);
        ITL_DIAG_PROP(controller, "ItlwmLLWSideCarLast", value);
        ITL_DIAG_PROP(controller, "ItlwmLLWSideCarPrePost", value);
        controller->setProperty(key, value);
        ITL_DIAG_PROP(controller, "ItlwmLLWSideCarFlag", sidecarFlag, 8);
        ITL_DIAG_PROP(controller, "ItlwmLLWSideCarRealtime", realtimeFlag, 8);
        ITL_DIAG_PROP(controller, "ItlwmLLWSideCarPeerCap", peerBase[0x49], 8);
        ITL_DIAG_PROP(controller, "ItlwmLLWSideCarPeerMAC", mac);
        char dump[600];
        size_t used = 0;
        for (size_t i = 0; i < 0x100 && used + 4 < sizeof(dump); ++i)
            used += snprintf(dump + used, sizeof(dump) - used, "%02x", peerBase[i]);
        ITL_DIAG_PROP(controller, "ItlwmLLWSideCarPeerDump", dump);
    }
#endif
}

// Rolling read-only trace for the first LLW entry points after the camera starts.
// The ring stops after 24 unchanged events so hot paths do not keep writing.
static uint32_t gLLWTraceSeq;
static int gLLWTraceFlag = -1;
static void llwTrace(const char *tag, void *peerManager, IO80211Controller *controller)
{
#if ITL_DIAG_ENABLED

    if (controller == nullptr)
        return;
    int flag = -1;
    void *peer = nullptr;
    uint8_t cap = 0;
    if (peerManager) {
        uint8_t *base = *reinterpret_cast<uint8_t **>(
            reinterpret_cast<uint8_t *>(peerManager) + 0x20);
        if (base) {
            flag = base[0x3f32];
            peer = *reinterpret_cast<void **>(base + 0x40c8);
            if (peer) {
                uint8_t *peerBase = *reinterpret_cast<uint8_t **>(
                    reinterpret_cast<uint8_t *>(peer) + 0x20);
                if (peerBase)
                    cap = peerBase[0x49];
            }
        }
    }
    if (gLLWTraceSeq >= 24 && flag == gLLWTraceFlag)
        return;
    char value[160];
    char key[40];
    snprintf(value, sizeof(value), "%s f=%d p=%p cap=%u", tag, flag, peer, cap);
    snprintf(key, sizeof(key), "ItlwmLLWTrace%u", gLLWTraceSeq & 15);
    controller->setProperty(key, value);
    ITL_DIAG_PROP(controller, "ItlwmLLWTraceSeq", gLLWTraceSeq + 1, 32);
    ++gLLWTraceSeq;
    gLLWTraceFlag = flag;
#endif
}

bool ItlLLWInterface::init()
{
    if (!IO80211InfraProtocol::init())
        return false;
    bzero(reorder, sizeof(reorder));
    itlLLWSetLowLatencyEnabled(this, true);
    return true;
}

// Ask awdl0's peer manager to schedule this companion as realtime data. The native path for
// Continuity Camera is a realtime traffic registration; on this driver the peer/flow bookkeeping
// that would create one is bypassed, so set the same manager flag directly. IO80211Family's
// realTimeDataModeRequired() reads it and setScheduleState remaps Data to RealTimeData.
void ItlLLWInterface::applyRealtime(bool enable)
{
    realtimeRequested = enable;
    if (realtimeApplied == enable)
        return;
#if defined(__IO80211_TARGET) && __IO80211_TARGET == __MAC_26_0
    static int realtimeMode = -1;
    if (realtimeMode < 0) {
        int value = 1;
        PE_parse_boot_argn("itlawdlrealtime", &value, sizeof(value));
        realtimeMode = value;
        ITL_DIAG_PROP(this, "ItlwmLLWRealtimeMode", realtimeMode, 32);
    }
    if (enable && realtimeMode == 0)
        return;
    if (!parent) {
        ITL_DIAG_PROP(this, "ItlwmLLWRealtimeState", "no-parent");
        return;
    }
    void *peerManager = itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent));
    if (!peerManager) {
        // The family may not have published the peer manager at the first link-up; publish()
        // retries while the stream keeps delivering frames.
        ITL_DIAG_PROP(this, "ItlwmLLWRealtimeState", "no-peer-manager");
        return;
    }
    llwLogSideCarState("apply-realtime", peerManager, controller);
    // The old one-shot synthetic RemoteCamera registration is now opt-in (-itlawdlrtginject=1). With RTG share
    // and the immediate peer-cache indication, macOS's own traffic registration is the primary path.
    static int rtgInject = -1;
    if (rtgInject < 0) {
        int value = 0;
        PE_parse_boot_argn("itlawdlrtginject", &value, sizeof(value));
        rtgInject = value;
        ITL_DIAG_PROP(this, "ItlwmLLWRealtimeRtgInject", rtgInject, 32);
    }
    if (enable && rtgInject != 0) {
        static uint32_t findPeerProbes;
        if (findPeerProbes < 20) {
            const uint8_t cameraMac[6] = {0x6a, 0x15, 0x7f, 0xb7, 0x54, 0xff};
            void *hit = itlLLWFindPeer(peerManager, cameraMac);
            ITL_DIAG_PROP(this, "AWDL_RTGFindPeer", (unsigned long long)(uintptr_t)hit, 64);
            ITL_DIAG_PROP(this, "AWDL_RTGFindPeerProbe", findPeerProbes, 32);
            ++findPeerProbes;
        }
        // Give the real traffic registration one isolated shot. It waits for the peer's AF status
        // for up to three seconds, so it must not run on the LLW work loop. The call only happens
        // once per loaded driver; the registration itself is the native path for Continuity Camera.
        if (!rtgRegistrationStarted) {
            rtgRegistrationStarted = true;
            retain();
            thread_call_t call = thread_call_allocate(&ItlLLWInterface::rtgRegistrationThread, this);
            if (call) {
                thread_call_enter(call);
                ITL_DIAG_PROP(this, "ItlwmLLWRealtimeState", "rtg-pending");
                // Let the native registration own the first transition. Setting fba2/f5f4 here
                // makes native take its "already active" path and reject the UMI.
                return;
            }
            release();
            rtgRegistrationStarted = false;
        }
        if (!rtgRegistrationDone) {
            ITL_DIAG_PROP(this, "ItlwmLLWRealtimeState", "rtg-pending");
            return;
        }
    }
    itlLLWSetRealTimeGroupState(peerManager, enable);
    itlLLWSetDataActiveRealTimePeer(peerManager, enable);
    realtimeApplied = enable;
    ++realtimeAttempts;
    ITL_DIAG_PROP(this, "ItlwmLLWRealtimeState", enable ? "realtime" : "data");
    ITL_DIAG_PROP(this, "ItlwmLLWRealtimeAttempts", realtimeAttempts, 32);
#else
    (void)enable;
    ITL_DIAG_PROP(this, "ItlwmLLWRealtimeState", "unsupported-target");
#endif
}

// Runs off the LLW work loop. setAwdlPeerTrafficRegistration sends the realtime UMI and then waits
// for the peer's AF status (up to three seconds), so the work loop must stay free to receive it.
void ItlLLWInterface::rtgRegistrationThread(thread_call_param_t p0, thread_call_param_t)
{
    ItlLLWInterface *self = static_cast<ItlLLWInterface *>(p0);
    if (self) {
        self->injectRtgRegistration();
        self->rtgRegistrationDone = true;
        self->release();
    }
}

// Read-only view of the native fields involved in the RTG exchange. manager+0x20 is the object
// whose 0x102ac word setEnsembleUMIStatus writes and handleEnsembleTrafficReg checks for 2.
static uint32_t rtgRead32(void *peerManager, uint32_t offset)
{
    uint8_t *base = *reinterpret_cast<uint8_t **>(reinterpret_cast<uint8_t *>(peerManager) + 0x20);
    if (!base)
        return 0xffffffffu;
    return *reinterpret_cast<volatile uint32_t *>(base + offset);
}

static void rtgWrite32(void *peerManager, uint32_t offset, uint32_t value)
{
    uint8_t *base = *reinterpret_cast<uint8_t **>(reinterpret_cast<uint8_t *>(peerManager) + 0x20);
    if (base)
        *reinterpret_cast<volatile uint32_t *>(base + offset) = value;
}

void ItlLLWInterface::injectRtgRegistration()
{
    if (!parent) {
        ITL_DIAG_PROP(this, "AWDL_RTGSynthStage", "no-parent");
        return;
    }
    void *peerManager = itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent));
    if (!peerManager) {
        ITL_DIAG_PROP(this, "AWDL_RTGSynthStage", "no-peer-manager");
        return;
    }
    const uint8_t cameraMac[6] = {0x6a, 0x15, 0x7f, 0xb7, 0x54, 0xff};
    void *peer = itlLLWFindPeer(peerManager, cameraMac);
    ITL_DIAG_PROP(this, "AWDL_RTGSynthPeer", (unsigned long long)(uintptr_t)peer, 64);
    if (!peer) {
        ITL_DIAG_PROP(this, "AWDL_RTGSynthStage", "no-peer");
        return;
    }
    RtgRegistration reg = {};
    reg.version = 1;
    memcpy(reg.addr, cameraMac, sizeof(cameraMac));
    reg.name_len = 14;
    memcpy(reg.name, "MPRemoteCamera", 14);
    reg.active = 1;
    // RemoteCameraState (0x40) | ContinuityRealTimeGroupState (0x1000). This is what the native
    // Continuity Camera registration carries; 0x1000 selects the realtime group path.
    reg.reserved2[0] = 0x40;
    reg.reserved2[1] = 0x10;

    uint32_t state = rtgRead32(peerManager, 0x102ac);
    ITL_DIAG_PROP(this, "AWDL_RTGStatePre", state, 32);
    ITL_DIAG_PROP(this, "AWDL_RTG6b2Pre", rtgRead32(peerManager, 0x6b2), 32);
    ITL_DIAG_PROP(this, "AWDL_RTGFba2Pre", rtgRead32(peerManager, 0xfba2), 32);
    // Observation build: the native path rewrites this word to 1 before it checks for 2, so seeding
    // it here cannot survive the call. Leave the native state untouched.
    ITL_DIAG_PROP(this, "AWDL_RTGStateForced", (uint32_t)0, 32);
    uint64_t start = 0;
    clock_get_uptime(&start);
    ITL_DIAG_PROP(this, "AWDL_RTGSynthStage", "calling-native");
    IOReturn result = itlLLWSetPeerTrafficRegistration(peerManager, &reg);
    uint64_t end = 0;
    clock_get_uptime(&end);
    uint64_t elapsed = 0;
    absolutetime_to_nanoseconds(end - start, &elapsed);
    ITL_DIAG_PROP(this, "AWDL_RTGSynthResult", (uint32_t)result, 32);
    ITL_DIAG_PROP(this, "AWDL_RTGSynthElapsedMs", (uint32_t)(elapsed / 1000000), 32);
    ITL_DIAG_PROP(this, "AWDL_RTGStatePost", rtgRead32(peerManager, 0x102ac), 32);
    ITL_DIAG_PROP(this, "AWDL_RTG6b2Post", rtgRead32(peerManager, 0x6b2), 32);
    ITL_DIAG_PROP(this, "AWDL_RTGFba2Post", rtgRead32(peerManager, 0xfba2), 32);
    IOSleep(200);
    ITL_DIAG_PROP(this, "AWDL_RTGStatePost200", rtgRead32(peerManager, 0x102ac), 32);
    ITL_DIAG_PROP(this, "AWDL_RTG6b2Post200", rtgRead32(peerManager, 0x6b2), 32);
    ITL_DIAG_PROP(this, "AWDL_RTGFba2Post200", rtgRead32(peerManager, 0xfba2), 32);
    ITL_DIAG_PROP(this, "AWDL_RTGSynthStage", "done");
    ITL_DIAG_PROP(this, "AWDL_RTGSynthDone", 1, 32);
}

bool ItlLLWInterface::setLinkAddress(const uint8_t *address)
{
    if (address == nullptr)
        return false;
    void *pm = parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr;
    llwTrace("setLinkAddress", pm, controller);
    llwLogSideCarState("pre-link-address", pm, controller);
    // setInterfaceEnable() re-applies the init MAC, so updating only the live
    // ifnet is not enough: keep the init value and the unique id in sync too.
    memcpy(linkAddress, address, sizeof(linkAddress));
    memcpy(uniqueId, address, 6);
    ether_addr mac = {};
    memcpy(mac.octet, address, sizeof(mac.octet));
    itlLLWSetInitMacAddress(this, &mac);
    llwLogSideCarState("post-init-mac-link", pm, controller);
    ifnet_t interface = bsdInterface;
    if (interface == nullptr)
        interface = getBSDInterface();
    if (interface == nullptr)
        return false;
    const bool ok = ifnet_set_lladdr(interface, address, 6) == 0;
    ITL_DIAG_PROP(this, "ItlwmLLWLinkAddressSynced", ok);
    llwLogSideCarState("post-link-address", pm, controller);
    return ok;
}

void ItlLLWInterface::free()
{
    tearDown();
    IO80211InfraProtocol::free();
}

void ItlLLWInterface::stage(const char *name)
{
    ITL_DIAG_PROP(this, "ItlwmLLWStage", name);
    if (controller)
        ITL_DIAG_PROP(controller, "ItlwmLLWStage", name);
}

const char *ItlLLWInterface::bsdName()
{
    const char *name = itlLLWGetBSDName(this);
    return (name && name[0]) ? name : "llw0";
}

IOReturn ItlLLWInterface::bringUp(IO80211Controller *owner, IOWorkLoop *loop, AWDLInterface *parentInterface,
                                  const ether_addr &address, int rule)
{
    if (!owner || !loop || !parentInterface || started || attached)
        return kIOReturnBadArgument;
    controller = owner;
    parent = parentInterface;
    receiveRule = rule;
    int requestedMtu = 0;
    PE_parse_boot_argn("itlawdlllwmtu", &requestedMtu, sizeof(requestedMtu));
    mtu = (requestedMtu >= 1280 && requestedMtu <= 1500) ? uint32_t(requestedMtu) : 1500;
    (void)requestedMtu;
    workLoop = loop;
    workLoop->retain();
    auto fail = [this](const char *where, IOReturn result) {
        stage(where);
        ITL_DIAG_PROP(this, "ItlwmLLWFailure", result, 32);
        if (controller)
            ITL_DIAG_PROP(controller, "ItlwmLLWFailure", result, 32);
        tearDown();
        return result;
    };

    stage("configuring");
    setInterfaceRole(kLowLatencyRole);
    setInterfaceId(kLowLatencyInterfaceId);
    itlLLWSetLowLatencyEnabled(this, true);
    // Before start: for role 2 the family's start takes the peer manager from the parent, and fails without one.
    itlLLWSetParentInterface(this, parent);
    void *sidecarProbe = itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent));
    llwLogSideCarState("pre-companion", sidecarProbe, controller);
    itlLLWSetCompanion(parent, this);
    companionSet = true;
    llwLogSideCarState("post-companion", sidecarProbe, controller);
    itlLLWSetCompanionInterfaceId(this, itlLLWGetInterfaceId(parent));
    llwLogSideCarState("post-companion-id", sidecarProbe, controller);

    stage("attaching");
    if (!attach(controller))
        return fail("attach-failed", kIOReturnError);
    attached = true;
    llwLogSideCarState("post-attach", sidecarProbe, controller);
    if (!controller->attachInterface(this, controller))
        return fail("controller-attach-failed", kIOReturnError);
    llwLogSideCarState("post-controller-attach", sidecarProbe, controller);

    ether_addr mac = address;
    memcpy(linkAddress, address.octet, sizeof(linkAddress));
    itlLLWSetInitMacAddress(this, &mac);
    llwLogSideCarState("post-init-mac", sidecarProbe, controller);

    stage("starting");
    if (!IO80211InfraProtocol::start(controller))
        return fail("family-start-failed", kIOReturnError);
    started = true;
    llwLogSideCarState("post-start", sidecarProbe, controller);

    stage("allocating");
    // A packet pool, as awdl0 uses on Tahoe (a quantum pool is refused for a network interface).
    // upstream 0.8.0-alpha.1 (PR #164): enlarge llw0 RX pool/queues so Continuity Camera video frames don't starve.
    const IOSkywalkPacketBufferPool::PoolOptions txOptions = {1024, 1024, 2048, 1, 4096, 0, 0};
    const IOSkywalkPacketBufferPool::PoolOptions rxOptions = {1024, 1024, 2048, 1, 4096, 0, 0};
    txPool = IOSkywalkPacketBufferPool::withName("itlwm-llw-tx", this, 1, &txOptions);
    rxPool = IOSkywalkPacketBufferPool::withName("itlwm-llw-rx", this, 1, &rxOptions);
    if (!txPool || !rxPool)
        return fail("pool-failed", kIOReturnNoMemory);
    packetQueues[0] = itlMakeTxSubmission(txPool, 64, 0, this, transmitAction, nullptr, 0);
    packetQueues[1] = itlMakeTxCompletion(txPool, 64, 0, this, nullptr, nullptr, 0);
    packetQueues[2] = itlMakeRxSubmission(rxPool, 128, 1, 0, this, receiveSupplyAction, nullptr, 0);
    packetQueues[3] = itlMakeRxCompletion(rxPool, 128, 0, this, nullptr, nullptr, 0);
    for (auto queue : packetQueues)
        if (!queue)
            return fail("queue-failed", kIOReturnNoMemory);
    for (auto queue : packetQueues) {
        const IOReturn result = workLoop->addEventSource(queue);
        if (result != kIOReturnSuccess)
            return fail("queue-add-failed", result);
        ++addedQueues;
    }

    IOSkywalkEthernetInterface::RegistrationInfo info = {};
    if (!initRegistrationInfo(&info, 1, sizeof(info)))
        return fail("registration-info-failed", kIOReturnBadArgument);
    // The fields Apple's createSkywalkInterface sets for the low latency role (macOS 26): the same as awdl0's
    // except for the name prefix.
    auto put32 = [&info](size_t offset, UInt32 value) { memcpy(info.bytes + offset, &value, sizeof(value)); };
    auto get32 = [&info](size_t offset) { UInt32 value; memcpy(&value, info.bytes + offset, sizeof(value)); return value; };
    put32(0x0c, 3);
    put32(0x14, 2);
    put32(0x24, 0x80);
    put32(0x28, 0x80);
    const char *prefix = "llw";
    memcpy(info.bytes + 0x30, &prefix, sizeof(prefix));
    put32(0x38, 0);
    memcpy(info.bytes + 0x3c, &headroom, sizeof(headroom));
    put32(0x40, 4);
    // Apple takes the headroom off the two frame size defaults rather than setting them.
    ITL_DIAG_PROP(this, "ItlwmLLWDefaultFrameSizes", (UInt64(get32(0x48)) << 32) | get32(0x4c), 64);
    const size_t frameSizeOffsets[] = {0x48, 0x4c};
    for (size_t offset : frameSizeOffsets)
        if (get32(offset) > headroom)
            put32(offset, get32(offset) - headroom);
    memcpy(uniqueId, &mac, 6);
    uniqueId[6] = 'l';
    uniqueId[7] = 'l';
    memcpy(info.bytes + 0x108, &mac, sizeof(mac));
    IOSkywalkPacketQueue *queues[4];
    for (UInt32 i = 0; i < 4; ++i)
        queues[i] = reinterpret_cast<IOSkywalkPacketQueue *>(packetQueues[i]);

    stage("registering");
    const IOReturn result = registerEthernetInterface(&info, queues, 4, txPool, rxPool, 0);
    if (result != kIOReturnSuccess)
        return fail("registration-failed", result);
    registered = true;
    llwLogSideCarState("post-register", sidecarProbe, controller);
    for (auto queue : packetQueues)
        queue->enable();
    registerService(kIOServiceAsynchronous);
    setRunningState(false);
    ITL_DIAG_PROP(this, "ItlwmLLWReceiveRule", UInt64(receiveRule), 32);
    ITL_DIAG_PROP(this, "ItlwmLLWBSDName", bsdName());
    stage("registered");
    publish(true);
    return kIOReturnSuccess;
}

void ItlLLWInterface::tearDown()
{
    applyRealtime(false);
    realtimeRequested = false;
    if (registered) {
        registered = false;
        deregisterEthernetInterface(0);
    }
    bsdInterface = nullptr;
    for (UInt32 i = addedQueues; i; --i) {
        packetQueues[i - 1]->disable();
        if (workLoop)
            workLoop->removeEventSource(packetQueues[i - 1]);
    }
    addedQueues = 0;
    for (auto &queue : packetQueues)
        OSSafeReleaseNULL(queue);
    OSSafeReleaseNULL(txPool);
    OSSafeReleaseNULL(rxPool);
    if (companionSet) {
        companionSet = false;
        if (parent)
            itlLLWSetCompanion(parent, nullptr);
    }
    if (started) {
        started = false;
        IO80211InfraProtocol::stop(controller);
    }
    if (attached) {
        attached = false;
        controller->detachInterface(this, false);
        detach(controller);
    }
    OSSafeReleaseNULL(workLoop);
    parent = nullptr;
}

IOReturn ItlLLWInterface::prepareBSDInterface(struct __ifnet *ifp, unsigned int flags)
{
    void *pm = parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr;
    llwTrace("prepareBSD", pm, controller);
    llwLogSideCarState("pre-prepare-bsd", pm, controller);
    const IOReturn result = IO80211InfraProtocol::prepareBSDInterface(ifp, flags);
    llwLogSideCarState("post-prepare-bsd", pm, controller);
    if (result == kIOReturnSuccess && ifp) {
        bsdInterface = reinterpret_cast<ifnet_t>(ifp);
        const errno_t error = ifnet_set_mtu(bsdInterface, mtu);
        ITL_DIAG_PROP(this, "ItlwmLLWMtu", mtu, 32);
        ITL_DIAG_PROP(this, "ItlwmLLWMtuResult", error, 32);
    }
    return result;
}

IOReturn ItlLLWInterface::processBSDCommand(struct __ifnet *ifp, unsigned int command, void *data)
{
    llwTrace("processBSDCommand", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller);
    // _IOW('i', 200, ifreq), _IOW('i', 200, ifdrv), _IOWR('i', 201, ifreq), _IOWR('i', 201, ifdrv) and _IOWR('i', 200, ifreq):
    // the values Apple's low latency interface compares against (macOS 26).
    if (command == 0x802069c8 || command == 0x802869c8 || command == 0xc02069c8 || command == 0xc02069c9 ||
        command == 0xc02869c9)
        return EINVAL;
    return IO80211InfraProtocol::processBSDCommand(ifp, command, data);
}

IOReturn ItlLLWInterface::setPowerState(unsigned long state, IOService *device)
{
    llwTrace("setPowerState", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller);
    // Skip IO80211InfraInterface's part: see the declaration.
    return IO80211SkywalkInterface::setPowerState(state, device);
}

SInt32 ItlLLWInterface::initBSDInterfaceParameters(ifnet_init_eparams *params, sockaddr_dl **address)
{
    const SInt32 result = IO80211InfraProtocol::initBSDInterfaceParameters(params, address);
    if (result == 0 && params) {
        // ifnet_init_eparams: the unique id pointer at +0x10 and its length at +0x18 (as Apple's override writes them).
        uint8_t *raw = reinterpret_cast<uint8_t *>(params);
        const uint8_t *id = uniqueId;
        const uint32_t length = sizeof(uniqueId);
        memcpy(raw + 0x10, &id, sizeof(id));
        memcpy(raw + 0x18, &length, sizeof(length));
    }
    return result;
}

// As Apple's low latency interface: the family's part, then report the link and bring it up when enabling.
SInt32 ItlLLWInterface::setInterfaceEnable(bool enable)
{
    void *pm = parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr;
    llwTrace("setInterfaceEnable", pm, controller);
    llwLogSideCarState("pre-enable", pm, controller);
    IO80211InfraProtocol::setInterfaceEnable(enable);
    llwLogSideCarState("post-enable", pm, controller);
    if (enable) {
        ++enableCalls;
        // The family can re-apply the address it captured at registration
        // (the old awdl0 address) when the stream brings llw0 up. Re-assert
        // the current parent address after that.
        if (bsdInterface != nullptr &&
            memcmp(linkAddress, "\0\0\0\0\0\0", sizeof(linkAddress)) != 0)
        {
            const bool ok = ifnet_set_lladdr(bsdInterface, linkAddress, sizeof(linkAddress)) == 0;
            ITL_DIAG_PROP(this, "ItlwmLLWEnableReapply", ok);
        }
        reportLinkStatus(3, 0x80);
        llwLogSideCarState("post-report-link", pm, controller);
        setLinkState(kIO80211NetworkLinkUp, 1, false, 0, 0);
        llwLogSideCarState("post-linkstate", pm, controller);
        applyRealtime(true);
        llwLogSideCarState("post-apply", pm, controller);
    } else {
        ++disableCalls;
        applyRealtime(false);
    }
    publish(true);
    return 0;
}

// 0 link-local, 1 unique local, 2 multicast, 3 anything else, by IPv6 destination.
static unsigned destinationClass(const uint8_t *ipv6, size_t length)
{
    if (!ipv6 || length < 40)
        return 3;
    const uint8_t *destination = ipv6 + 24;
    if (destination[0] == 0xff)
        return 2;
    if (destination[0] == 0xfe && (destination[1] & 0xc0) == 0x80)
        return 0;
    if ((destination[0] & 0xfe) == 0xfc)
        return 1;
    return 3;
}

void ItlLLWInterface::noteDestination(const uint8_t *ipv6, size_t length, bool transmitted)
{
    ++(transmitted ? txClass : rxClass)[destinationClass(ipv6, length)];
}

void ItlLLWInterface::publish(bool force)
{
    llwTrace("publish", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller);
    if (realtimeRequested && !realtimeApplied)
        applyRealtime(true);
    const unsigned events = txCallbacks + rxDelivered + rxFailed + rxWanted;
    if (!force && events - lastPublished < 64)
        return;
    lastPublished = events;
    ITL_DIAG_PROP(this, "ItlwmLLWEnableCalls", enableCalls, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWDisableCalls", disableCalls, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWTxOffered", txOffered, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWTxForwarded", txForwarded, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWTxDropped", txDropped, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWTxCompleteFailed", txCompleteFailed, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWRxWanted", rxWanted, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWRxDelivered", rxDelivered, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWRxFailed", rxFailed, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWAWDLRxParseBad", awdlRxParseBad, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWAWDLRxNotOurs", awdlRxNotOurs, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWAWDLRxSelf", awdlRxSelf, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWAWDLRxAllocFail", awdlRxAllocFail, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWAWDLRxPrepFail", awdlRxPrepFail, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWAWDLRxCopyFail", awdlRxCopyFail, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWAWDLRxQueueFail", awdlRxQueueFail, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWAWDLRxDelivered", awdlRxDelivered, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWAWDLRxDisabled", awdlRxDisabled, 32);
    ITL_DIAG_PROP(this, "ItlwmLLWAWDLRxMetaOther", awdlRxMetaOther, 32);
    char classes[96];
    snprintf(classes, sizeof(classes), "linklocal %u, uniquelocal %u, multicast %u, other %u",
             txClass[0], txClass[1], txClass[2], txClass[3]);
    ITL_DIAG_PROP(this, "ItlwmLLWTxDestinations", classes);
    snprintf(classes, sizeof(classes), "linklocal %u, uniquelocal %u, multicast %u, other %u",
             rxClass[0], rxClass[1], rxClass[2], rxClass[3]);
    ITL_DIAG_PROP(this, "ItlwmLLWRxDestinationsSeen", classes);
}

// Every frame llw0 sends goes into awdl0's ring, to be sent to the same peers on the same schedule. The packet
// is given back to macOS at once: the ring holds a copy.
UInt32 ItlLLWInterface::transmit(IOSkywalkPacket *const *packets, UInt32 count)
{
    llwTrace("transmit", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller);
    ++txCallbacks;
    UInt32 taken = 0;
    while (taken < count) {
        const UInt32 batch = (count - taken) < 32 ? (count - taken) : 32;
        for (UInt32 i = 0; i < batch; ++i) {
            auto *packet = reinterpret_cast<SkyPacketView *>(packets[taken + i]);
            const UInt32 length = packet ? packet->getDataLength() : 0;
            const auto *base = packet && packet->getPacketBufferCount() ?
                reinterpret_cast<const uint8_t *>(packet->getDataVirtualAddress()) : nullptr;
            ++txOffered;
            if (!base || length < 14) {
                ++txDropped;
                continue;
            }
            const uint8_t *frame = base + itlPacketGetDataOffset(packet);
            noteDestination(frame + 14, length - 14, true);
            if (parent && parent->queueCompanionTransmit(frame, length))
                ++txForwarded;
            else
                ++txDropped;
        }
        // Count must stay below the completion queue's capacity (64).
        const IOReturn result = itlTxComplete(packetQueues[1], reinterpret_cast<void *const *>(packets + taken), batch, 0);
        if (result != kIOReturnSuccess) {
            ++txCompleteFailed;
            ITL_DIAG_PROP(this, "ItlwmLLWTxCompleteLastError", result, 32);
            break;
        }
        taken += batch;
    }
    publish(false);
    return taken;
}

UInt32 ItlLLWInterface::transmitAction(OSObject *owner, IOSkywalkTxSubmissionQueue *, IOSkywalkPacket *const *packets,
                                       UInt32 count, void *)
{
    auto *interface = OSDynamicCast(ItlLLWInterface, owner);
    if (!interface || !packets || !count || !interface->registered)
        return 0;
    return interface->transmit(packets, count);
}

UInt32 ItlLLWInterface::receiveSupplyAction(OSObject *owner, IOSkywalkRxSubmissionQueue *, IOSkywalkPacket *const *,
                                            UInt32, void *)
{
    if (auto *interface = OSDynamicCast(ItlLLWInterface, owner))
        ++interface->rxSupplyCallbacks;
    return 0;
}

bool ItlLLWInterface::wants(const AWDL::DataFrameView &view)
{
    llwTrace("wants", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller);
    if (!registered)
        return false;
    noteDestination(view.ip.bytes, view.ip.length, false);
    const bool uniqueLocal = destinationClass(view.ip.bytes, view.ip.length) == 1;
    // Plain RFC 1042 frames are llw0's by definition (what Broadcom's host does); other frames follow the rule.
    const bool wanted = view.ip.rfc1042 || (receiveRule == ReceiveUniqueLocal && uniqueLocal);
    if (uniqueLocal || view.ip.rfc1042) {
        ++rxWanted;
        publish(false);
    }
    return wanted;
}

// The radio can hand A-MPDU subframes to the driver in completion order rather than in
// 802.11 sequence order.  AVConference treats a backwards RTP timestamp as a lost frame,
// asks for a refresh and eventually the client resets the stream.  Keep a small per-TID
// window here, before the packet reaches llw0, and only release contiguous frames.
bool ItlLLWInterface::deliver(const AWDL::DataFrameView &view)
{
    llwTrace("deliver", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller);
    if (!registered || !rxPool || !workLoop || !workLoop->inGate())
        return false;
    // Diagnostic build: skip the 802.11-sequence reorder window. This isolates
    // upstream loss from reorder-induced loss while testing the video path.
    return deliverNow(view);
    if (view.ip.length > kReorderPayloadBytes)
        return deliverNow(view);

    ReorderState &state = reorderState(view.tid);
    const uint16_t sequence = view.wifiSequence & 0x0fff;
    if (!state.haveExpected) {
        state.haveExpected = true;
        state.expected = sequence;
        return deliverNow(view);
    }

    const uint16_t ahead = uint16_t((sequence - state.expected) & 0x0fff);
    if (ahead == 0) {
        state.gapStartNs = 0;
        const bool delivered = deliverNow(view);
        state.expected = uint16_t((sequence + 1) & 0x0fff);
        drainReorder(state);
        return delivered;
    }

    // More than half the sequence space behind: duplicate or a stale retransmit.
    if (ahead >= 0x0800)
        return true;

    // A window-sized jump means the radio lost a run of frames; do not stall the stream
    // waiting for all of them.  Deliver this frame and restart the window at it.
    if (ahead >= kReorderWindow) {
        state.gapStartNs = 0;
        state.expected = sequence;
        const bool delivered = deliverNow(view);
        state.expected = uint16_t((sequence + 1) & 0x0fff);
        drainReorder(state);
        return delivered;
    }

    ReorderSlot &slot = state.slots[sequence % kReorderWindow];
    if (slot.valid && slot.wifiSequence == sequence)
        return true; // duplicate

    if (state.gapStartNs == 0)
        state.gapStartNs = llwNowNs();

    slot.valid = true;
    slot.wifiSequence = sequence;
    slot.ipSequence = view.ip.sequence;
    slot.length = uint16_t(view.ip.length);
    slot.minExtension = view.ip.minExtension;
    slot.presence = view.ip.presence;
    slot.rfc1042 = view.ip.rfc1042;
    memcpy(slot.source, view.source, sizeof(slot.source));
    memcpy(slot.destination, view.destination, sizeof(slot.destination));
    memcpy(slot.payload, view.ip.bytes, view.ip.length);

    // If the missing predecessor never arrives, skip forward to the oldest buffered
    // frame.  Ten milliseconds is below the player's 83 ms jitter target.
    if (state.gapStartNs != 0 && llwNowNs() - state.gapStartNs >= kReorderGapTimeoutNs) {
        uint16_t next = state.expected;
        bool found = false;
        for (unsigned offset = 1; offset < kReorderWindow; ++offset) {
            const uint16_t candidate = uint16_t((state.expected + offset) & 0x0fff);
            const ReorderSlot &candidateSlot = state.slots[candidate % kReorderWindow];
            if (candidateSlot.valid && candidateSlot.wifiSequence == candidate) {
                next = candidate;
                found = true;
                break;
            }
        }
        if (found) {
            state.expected = next;
            state.gapStartNs = 0;
            drainReorder(state);
        }
    }
    return true;
}

ItlLLWInterface::ReorderState &ItlLLWInterface::reorderState(uint8_t tid)
{
    return reorder[tid & (kReorderTids - 1)];
}

bool ItlLLWInterface::deliverSlot(const ReorderSlot &slot)
{
    AWDL::DataFrameView view = {};
    view.ip.bytes = slot.payload;
    view.ip.length = slot.length;
    view.ip.sequence = slot.ipSequence;
    view.ip.minExtension = slot.minExtension;
    view.ip.presence = slot.presence;
    view.ip.rfc1042 = slot.rfc1042;
    view.source = slot.source;
    view.destination = slot.destination;
    view.wifiSequence = slot.wifiSequence;
    return deliverNow(view);
}

void ItlLLWInterface::drainReorder(ReorderState &state)
{
    for (;;) {
        ReorderSlot &slot = state.slots[state.expected % kReorderWindow];
        if (!slot.valid || slot.wifiSequence != state.expected)
            break;
        slot.valid = false;
        deliverSlot(slot);
        state.expected = uint16_t((state.expected + 1) & 0x0fff);
    }
}

// The same steps awdl0's receive path takes, with this interface's pool and queues.
bool ItlLLWInterface::deliverNow(const AWDL::DataFrameView &view)
{
    if (!registered || !rxPool || !workLoop || !workLoop->inGate())
        return false;
    auto *pool = reinterpret_cast<SkyPoolView *>(rxPool);
    SkyPacketView *packet = nullptr;
    bool delivered = false;
    if (pool->allocatePacket(1, &packet, 1) == kIOReturnSuccess && packet) {
        const size_t wanted = 14 + view.ip.length;
        if (packet->prepareWithQueue(packetQueues[2], 0, 0) == kIOReturnSuccess && packet->getPacketBufferCount() == 1 &&
            packet->setDataLength(unsigned(wanted)) == kIOReturnSuccess && packet->getDataLength() == wanted) {
            auto *bytes = reinterpret_cast<uint8_t *>(packet->getDataVirtualAddress());
            size_t written = 0;
            if (bytes && AWDL::copyDataEthernet(view, bytes, wanted, &written) == AWDL::BuildResult::Ready &&
                written == wanted && itlPacketSetHeadroom(packet, 0) == kIOReturnSuccess &&
                itlPacketSetLinkHeaderLength(packet, 14) == kIOReturnSuccess &&
                itlRxEnqueue(packetQueues[3], &packet, 1, 0) == kIOReturnSuccess) {
                // The queue owns the packet now.
                delivered = true;
            }
        }
        if (!delivered) {
            packet->setDataLength(0);
            packet->completeWithQueue(packetQueues[2], 0, 0);
            pool->deallocatePacket(packet);
        }
    }
    ++(delivered ? rxDelivered : rxFailed);
    publish(false);
    return delivered;
}
#endif