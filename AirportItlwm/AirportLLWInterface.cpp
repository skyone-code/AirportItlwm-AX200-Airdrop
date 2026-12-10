// llw0, the low latency companion of awdl0. See AirportLLWInterface.hpp for what it is and where the sequence
// comes from.

#include "AirportItlwmV2.hpp"
#include "AirportLLWInterface.hpp"
#include <IOKit/IOCommandGate.h>
#include <kern/thread_call.h>

// The controller's command gate on the AirportItlwm work loop (AirportItlwm.cpp). IO80211 only
// tolerates our native calls on that thread.
extern IOCommandGate *_fCommandGate;

// Opens the cached-UMI re-offer window (AirportItlwmV2.cpp). Used right after a successful
// promotion so the peer sees an offer that already carries the group TLV.
extern "C" void itlAwdlOpenUmiResendWindow(void);

#if defined(ITL_AWDL_LLW)
#include "AirportAWDLInterface.hpp"
#include <Airport/IOSkywalkPacketView.h>
#include "AirportItlwmDiag.h"
#include <AWDL/AWDLRealtime.hpp>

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
// The peer macOS itself registered for real-time service, shared from the awdl0 side
// (AirportItlwmV2.cpp). The LLW companion injects its registration for that peer, so a Camera
// to Sidecar switch serves the iPad instead of a hardcoded address.
bool itlAwdlRtServedPeer(uint8_t out[6], char *nameOut, size_t nameCap, size_t *nameLenOut);
// The driver-side supply of the RTG peer state and group membership (AirportItlwmV2.cpp). The
// three peer bits are normally written by the peer's own RTG TLV; iOS never sends one to this
// driver, so the companion supplies the same end state and native builds the member from it.
void *itlAwdlPromotePeerToRtg(void *peerManager, const uint8_t *address, uint32_t role, uint32_t type);
// The transmitter of the last AWDL frame addressed to awdl0 — the only runtime source for the peer
// identity, because the registration macOS sends carries a zero address.
bool itlAwdlRxPeer(uint8_t out[6], uint64_t maxAgeUS, uint64_t *ageUS);
bool itlAwdlRtName(char *out, size_t cap);

static uint64_t llwNowUs()
{
    uint64_t uptime = 0, ns = 0;
    clock_get_uptime(&uptime);
    absolutetime_to_nanoseconds(uptime, &ns);
    return ns / 1000;
}

// The registration target: the peer macOS itself asked us to serve through the traffic
// registration IOCTL — the iPad during Sidecar, the iPhone during Continuity Camera. macOS sends
// that registration with a zero address, so when the address is unusable the peer is taken from
// the receive path instead: the station that addresses its frames to this interface. No hardcoded
// address exists anywhere in this path.
static bool rtgServedTarget(uint8_t out[6], char *nameOut, size_t nameCap, size_t *nameLenOut)
{
    uint8_t served[6];
    char servedName[33] = {};
    size_t servedLen = 0;
    const bool registered = itlAwdlRtServedPeer(served, servedName, sizeof(servedName), &servedLen);
    if (!registered) {
        // Address unusable: fall back to the peer the receive path saw.
        if (!itlAwdlRxPeer(served, 30000000ULL, nullptr))
            return false;
        servedName[0] = 0;
        servedLen = 0;
        itlAwdlRtName(servedName, sizeof(servedName));
    }
    memcpy(out, served, 6);
    if (nameOut && nameCap) {
        memcpy(nameOut, servedName, nameCap - 1);
        nameOut[nameCap - 1] = 0;
    }
    if (nameLenOut)
        *nameLenOut = servedLen;
    return true;
}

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

#if ITL_DIAG_ENABLED
// Read-only sidecar-state snapshot. Native IO80211AWDLPeerManager keeps the
// sidecar peer at manager+0x20 -> +0x40c8 and the sidecar flag at +0x3f32.
// This never writes anything; it only tells us whether llw bring-up is the
// point where native fills those fields.
static void llwLogSideCarState(const char *tag, void *peerManager, IO80211Controller *controller)
{
    char value[256];
    char key[64];
    snprintf(key, sizeof(key), "ItlwmLLWSideCar_%s", tag);
    if (peerManager == nullptr) {
        snprintf(value, sizeof(value), "peerManager=null");
        if (controller) {
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarLast", value));
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarPrePost", value));
            ITL_DIAG(controller->setProperty(key, value));
        }
        return;
    }
    uint8_t *base = *reinterpret_cast<uint8_t **>(
        reinterpret_cast<uint8_t *>(peerManager) + 0x20);
    if (base == nullptr) {
        snprintf(value, sizeof(value), "base=null");
        if (controller) {
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarLast", value));
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarPrePost", value));
            ITL_DIAG(controller->setProperty(key, value));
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
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarLast", value));
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarPrePost", value));
            ITL_DIAG(controller->setProperty(key, value));
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarFlag", sidecarFlag, 8));
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarRealtime", realtimeFlag, 8));
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarPeerMAC", "none"));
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
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarLast", value));
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarPrePost", value));
            ITL_DIAG(controller->setProperty(key, value));
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarFlag", sidecarFlag, 8));
            ITL_DIAG(controller->setProperty("ItlwmLLWSideCarRealtime", realtimeFlag, 8));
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
        ITL_DIAG(controller->setProperty("ItlwmLLWSideCarLast", value));
        ITL_DIAG(controller->setProperty("ItlwmLLWSideCarPrePost", value));
        ITL_DIAG(controller->setProperty(key, value));
        ITL_DIAG(controller->setProperty("ItlwmLLWSideCarFlag", sidecarFlag, 8));
        ITL_DIAG(controller->setProperty("ItlwmLLWSideCarRealtime", realtimeFlag, 8));
        ITL_DIAG(controller->setProperty("ItlwmLLWSideCarPeerCap", peerBase[0x49], 8));
        ITL_DIAG(controller->setProperty("ItlwmLLWSideCarPeerMAC", mac));
        char dump[600];
        size_t used = 0;
        for (size_t i = 0; i < 0x100 && used + 4 < sizeof(dump); ++i)
            used += snprintf(dump + used, sizeof(dump) - used, "%02x", peerBase[i]);
        ITL_DIAG(controller->setProperty("ItlwmLLWSideCarPeerDump", dump));
    }
}

// Rolling read-only trace for the first LLW entry points after the camera starts.
// The ring stops after 24 unchanged events so hot paths do not keep writing.
static uint32_t gLLWTraceSeq;
static int gLLWTraceFlag = -1;
static void llwTrace(const char *tag, void *peerManager, IO80211Controller *controller)
{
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
    ITL_DIAG(controller->setProperty(key, value));
    ITL_DIAG(controller->setProperty("ItlwmLLWTraceSeq", gLLWTraceSeq + 1, 32));
    ++gLLWTraceSeq;
    gLLWTraceFlag = flag;
}

bool ItlLLWInterface::init()
{
    if (!IO80211InfraProtocol::init())
        return false;
    bzero(reorder, sizeof(reorder));
    itlLLWSetLowLatencyEnabled(this, true);
    return true;
}

// Read-only sample of the native peer object. Publishes unconditionally (no change-detection) so an
// all-zero read is distinguishable from "never sampled". Reports:
//   peer+0x1b0..+0x1df  — AirDrop/pro-mode area, 0x1c8/0x1ca inside it
//   peer->[0x20]+0x690..+0x6df — the real-time group record, 0x698 bit0 = RTG TLV present
static void rtgSampleNativePeer(ItlLLWInterface *self, void *peer)
{
    // A MAC re-resolve does not make the native peer object safe to dereference: the peer manager
    // frees and reallocates these kalloc.type0.48 chunks under us, and three builds died at
    // base[0x1b0] on exactly that (201048, 031244, 054829). Sampling is therefore disarmed; only
    // the lookup outcome is published, which is all the probe ever needed to tell hit from miss.
    (void)peer;
    ITL_DIAG(self->setProperty("AWDL_RTGNativePeer", "disabled"));
}

// isSafeToSendUmiNow (0xffffff80022152f0) returns 0 when the manager shadow has +0x304 bit0 clear,
// or its +0x2f0 count is zero, or that count is >= byte[+0x4288] * dword[+0xf5e0]. Publishing all
// four lets a refused start name the clause that actually failed instead of blaming the peer type.
static void rtgSamplePeerManagerGate(ItlLLWInterface *self, void *mgr)
{
    if (!mgr) return;
    uint8_t *shadow = *reinterpret_cast<uint8_t **>(reinterpret_cast<uint8_t *>(mgr) + 0x20);
    if (!shadow) return;
    const uint32_t gateBit = shadow[0x304] & 1;
    const uint32_t slotCount = *reinterpret_cast<uint32_t *>(shadow + 0x2f0);
    const uint32_t seqSlots = shadow[0x4288];
    const uint32_t slotsMult = static_cast<uint32_t>(*reinterpret_cast<int32_t *>(shadow + 0xf5e0));
    ITL_DIAG(self->setProperty("AWDL_MgrGateBit", gateBit, 32));
    ITL_DIAG(self->setProperty("AWDL_MgrSlotCount", slotCount, 32));
    ITL_DIAG(self->setProperty("AWDL_MgrSeqSlots", seqSlots, 32));
    ITL_DIAG(self->setProperty("AWDL_MgrSlotsMult", slotsMult, 32));
}
#endif

// Ask awdl0's peer manager to schedule this companion as realtime data. The native path for
// Continuity Camera is a realtime traffic registration; on this driver the peer/flow bookkeeping
// that would create one is bypassed, so set the same manager flag directly. IO80211Family's
// realTimeDataModeRequired() reads it and setScheduleState remaps Data to RealTimeData.
#if ITL_DIAG_ENABLED
// The native peer this interface samples, resolved fresh on every use. Caching it was the panic
// in Kernel-2026-12-08-201048: once native removed the peer the cached pointer dangled, and
// rtgSampleNativePeer read base[0x1b0] out of a freed kalloc.type0.48 chunk.
void *ItlLLWInterface::resolveProbePeer(void *peerManager)
{
    if (!peerManager)
        return nullptr;
    if (rtgObservedPeerValid) {
        void *hit = itlLLWFindPeer(peerManager, rtgObservedPeer);
        if (hit)
            return hit;
    }
    if (rtgRegisteredValid)
        return itlLLWFindPeer(peerManager, rtgRegisteredMac);
    return nullptr;
}
#endif

void ItlLLWInterface::applyRealtime(bool enable)
{
    realtimeRequested = enable;
    // #155 point 3: the lease is ours to end when the session ends; a still-open lease would keep the
    // gate, ch6 and VO lifted for five more seconds after the camera stops.
    if (!enable)
        AWDL::clearRealtimeLease();
    // "Already applied" is not always a no-op: a new session changes the served peer, and the
    // registration has to be redone for it. The equality check therefore sits below the target
    // comparison, so a still-open llw0 can retarget instead of returning early here.
#if defined(__IO80211_TARGET) && __IO80211_TARGET == __MAC_26_0
    static int realtimeMode = -1;
    if (realtimeMode < 0) {
        int value = 1;
        PE_parse_boot_argn("itlawdlrealtime", &value, sizeof(value));
        realtimeMode = value;
        ITL_DIAG(setProperty("ItlwmLLWRealtimeMode", realtimeMode, 32));
    }
    if (enable && realtimeMode == 0)
        return;
    if (!parent) {
        ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "no-parent"));
        return;
    }
    void *peerManager = itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent));
    if (!peerManager) {
        // The family may not have published the peer manager at the first link-up; publish()
        // retries while the stream keeps delivering frames.
        ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "no-peer-manager"));
        return;
    }
    ITL_DIAG_ONLY(llwLogSideCarState("apply-realtime", peerManager, controller));
    // The peer whose AirDrop/pro-mode flags decide whether native enters ProMode5 is looked up
    // independently of the served registration: a registration with a zero address never resolves
    // to a peer, yet the UMI peer is the one we care about. Read-only lookup, refreshed each pass.
#if ITL_DIAG_ENABLED
    void *probePeer = resolveProbePeer(peerManager);
    setProperty("AWDL_RTGProbeLookup", probePeer ? "resolve-hit" : "resolve-miss");
    rtgSampleNativePeer(this, probePeer);
#endif
    if (enable) {
        uint8_t probeMac[6];
        char probeName[33] = {};
        size_t probeLen = 0;
        // Serve only what macOS registered. Nothing registered means no session yet (or one that
        // is already over); publish() retries while realtimeRequested stays set. The registration
        // this companion injected belonged to that peer, so it is forgotten here and the mode is
        // dropped: a later registration — even for the same address — is a new session.
        if (!rtgServedTarget(probeMac, probeName, sizeof(probeName), &probeLen)) {
            if (realtimeApplied) {
                itlLLWSetRealTimeGroupState(peerManager, false);
                itlLLWSetDataActiveRealTimePeer(peerManager, false);
                realtimeApplied = false;
            }
            rtgRegistrationDone = false;
            rtgRegisteredValid = false;
            ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "no-served-peer"));
            return;
        }
        static uint32_t findPeerProbes;
        {
            void *hit = itlLLWFindPeer(peerManager, probeMac);
            ITL_DIAG(setProperty("AWDL_RTGFindPeer", (unsigned long long)(uintptr_t)hit, 64));
            ITL_DIAG(setProperty("AWDL_RTGFindPeerProbe", findPeerProbes, 32));
            ITL_DIAG(setProperty("AWDL_RTGFindPeerTarget", "registration-peer"));
            ++findPeerProbes;
        }
        // Which session this is. The name survives a zero address, so the classification never
        // depends on the registration having a usable peer address. The camera groups are RTG
        // sessions too: they only looked like data sessions because the group never had a member.
        char regName[33] = {};
        itlAwdlRtName(regName, sizeof(regName));
        const bool rtgSession = strcmp(regName, "sidecar") == 0 ||
            strcmp(regName, "rtmode") == 0 || strcmp(regName, "ensemble") == 0 ||
            strcmp(regName, "RemoteScreen") == 0 || strcmp(regName, "MPRemoteCamera") == 0 ||
            strcmp(regName, "RemoteCamera") == 0 || strcmp(regName, "TVRemoteCamera") == 0 ||
            strcmp(regName, "airplay") == 0;
        // Sidecar and the screen/ensemble classes drive their own traffic registration. The camera
        // groups are driven by the companion's injected one, the path whose UMI exchange has been
        // verified, so that shot stays in place for them.
        const bool macOwnedRegistration = strcmp(regName, "sidecar") == 0 ||
            strcmp(regName, "rtmode") == 0 || strcmp(regName, "ensemble") == 0 ||
            strcmp(regName, "RemoteScreen") == 0;
        // Only a real camera session gets the injected registration. An unnamed or unrelated
        // registration used to fall into the same path and re-inject every two seconds, and every
        // shot flips the real-time state under a live stream — that is what took the camera
        // picture down on 20261207. Off by default; itlawdlrtgsynth=1 brings the shot back.
        const bool cameraSession = strcmp(regName, "MPRemoteCamera") == 0 ||
            strcmp(regName, "RemoteCamera") == 0 || strcmp(regName, "TVRemoteCamera") == 0;
        static int synthMode = -1;
        if (synthMode < 0) {
            int value = 0;
            PE_parse_boot_argn("itlawdlrtgsynth", &value, sizeof(value));
            synthMode = value;
            ITL_DIAG(setProperty("ItlwmLLWRtgSynthMode", synthMode, 32));
        }
        ITL_DIAG(setProperty("ItlwmLLWRtgClassName", regName));
        ITL_DIAG(setProperty("ItlwmLLWRtgSession", rtgSession ? 1 : 0, 32));
        ITL_DIAG(setProperty("ItlwmLLWRtgMacOwned", macOwnedRegistration ? 1 : 0, 32));
        if (!macOwnedRegistration && cameraSession && synthMode) {
            // A new session changes the served peer (camera -> Sidecar or back). Redo the
            // registration for it once the previous one has landed and no shot is in flight.
            if (rtgRegisteredValid && !rtgRegistrationStarted &&
                memcmp(probeMac, rtgRegisteredMac, sizeof(rtgRegisteredMac)) != 0)
            {
                // Drop the previous session's group state before registering for the new peer; the
                // mode is re-applied once the new registration lands.
                if (realtimeApplied) {
                    itlLLWSetRealTimeGroupState(peerManager, false);
                    itlLLWSetDataActiveRealTimePeer(peerManager, false);
                    realtimeApplied = false;
                }
                rtgRegistrationStarted = false;
                rtgRegistrationDone = false;
                rtgRegisteredValid = false;
                ITL_DIAG(setProperty("AWDL_RTGSynthRetarget", 1, 32));
            }
            // Give the real traffic registration one isolated shot. It waits for the peer's AF status
            // for up to three seconds, so it must not run on the LLW work loop. A failed shot retries
            // with backoff: the served peer may only appear once macOS sends its own registration.
            if (!rtgRegistrationStarted) {
                const uint64_t nowUs = llwNowUs();
                if (rtgLastAttemptUS && nowUs - rtgLastAttemptUS < 2000000ULL) {
                    ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "rtg-backoff"));
                    return;
                }
                rtgLastAttemptUS = nowUs;
                rtgRegistrationStarted = true;
                retain();
                thread_call_t call = thread_call_allocate(&ItlLLWInterface::rtgRegistrationThread, this);
                if (call) {
                    thread_call_enter(call);
                    ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "rtg-pending"));
                    // Let the native registration own the first transition. Setting fba2/f5f4 here
                    // makes native take its "already active" path and reject the UMI.
                    return;
                }
                release();
                rtgRegistrationStarted = false;
            }
            // rtgRegistrationDone is only set once the injected registration reached native
            // successfully; until then the transition stays pending and publish() retries.
            if (!rtgRegistrationDone) {
                ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "rtg-pending"));
                return;
            }
            // Reaching this point means the injected registration actually reached native: flip the
            // manager into RealTimeData mode, exactly as the verified Continuity Camera path did.
            // The old behavior set these flags even when the registration had failed ("no-peer" still
            // marked done), which turned the mode on with no group member and descheduled the Sidecar
            // stream within a second of it starting. Peer confirmation stays observable on awdl0
            // (AWDLRealTimeMode, AWDLRTGConfirmCount) but does not gate the transition.
        }

        // Promotion is only armed here. applyRealtime runs from the packet path (publish, called
        // from wants/deliverNow, i.e. the receive side); native panics if a send is originated
        // there ("trying to send on thread panic" @IO80211Glue.cpp:419), and it also panics when
        // the call is handed to a thread_call. transmit() is the one context that already hands
        // frames to native to send on the legal thread, so the group member is added there.
        {
            static int promoteMode = -1;
            if (promoteMode < 0) {
                int value = 1;
                PE_parse_boot_argn("itlawdlrtgpromote", &value, sizeof(value));
                promoteMode = value;
                ITL_DIAG(setProperty("ItlwmLLWRtgPromoteMode", promoteMode, 32));
            }
            if (promoteMode == 0) {
                rtgPromoteArmed = false;
                ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "rtg-promote-off"));
            } else if (rtgPromoted) {
                ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "rtg-promoted"));
            } else {
                rtgPromoteManager = peerManager;
                memcpy(rtgPromoteMac, probeMac, sizeof(rtgPromoteMac));
                // The camera registers with a zero address, so the peer to promote is the station
                // that is actually sending to llw0, recorded by wants().
                if (rtgPromoteMac[0] == 0 && rtgPromoteMac[1] == 0 && rtgPromoteMac[2] == 0 &&
                    rtgPromoteMac[3] == 0 && rtgPromoteMac[4] == 0 && rtgPromoteMac[5] == 0 &&
                    rtgObservedPeerValid)
                {
                    memcpy(rtgPromoteMac, rtgObservedPeer, sizeof(rtgPromoteMac));
                    ITL_DIAG(setProperty("AWDL_RTGPromoteMacSource", "observed-peer"));
                }
                if (!rtgObservedPeerValid && rtgPromoteMac[0] == 0) {
                    ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "rtg-wait-peer"));
                } else {
                    rtgPromoteArmed = true;
                    ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "rtg-armed"));
                    ITL_DIAG(setProperty("AWDL_RTGPromoteStage", "armed"));
                }
            }
        }
    } else {
        // Session over: the promoted member belongs to it.
        rtgPromoted = false;
        rtgPromoteArmed = false;
        rtgPromotedPeer = nullptr;
    }
    if (realtimeApplied == enable)
        return;
    itlLLWSetRealTimeGroupState(peerManager, enable);
    itlLLWSetDataActiveRealTimePeer(peerManager, enable);
    realtimeApplied = enable;
    ++realtimeAttempts;
    ITL_DIAG(setProperty("ItlwmLLWRealtimeState", enable ? "realtime" : "data"));
    ITL_DIAG(setProperty("ItlwmLLWRealtimeAttempts", realtimeAttempts, 32));
#else
    (void)enable;
    ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "unsupported-target"));
#endif
}

// Runs off the LLW work loop. setAwdlPeerTrafficRegistration sends the realtime UMI and then waits
// for the peer's AF status (up to three seconds), so the work loop must stay free to receive it.
void ItlLLWInterface::rtgRegistrationThread(thread_call_param_t p0, thread_call_param_t)
{
    ItlLLWInterface *self = static_cast<ItlLLWInterface *>(p0);
    if (self) {
        // Only a registration that actually reached native marks the attempt done. A failed shot
        // (no peer yet, native rejection) clears the started flag so applyRealtime retries with
        // backoff once the served peer shows up.
        const bool ok = self->injectRtgRegistration();
        self->rtgRegistrationDone = ok;
        if (!ok)
            self->rtgRegistrationStarted = false;
        self->release();
    }
}

// Runs on the controller command gate (_fCommandGate, owned by the AirportItlwm work loop). That is
// the only context where IO80211 accepts our calls on AX200: the driver has no Apple co-processor
// doing the sends for it, so every native message we originate has to travel on the same work loop
// thread that already owns setInterfaceEnable / setAwdlPeerTrafficRegistration. A thread_call
// (rtgPromoteThread earlier) and the packet path both panicked with "trying to send on thread
// panic" @ IO80211Glue.cpp:419.
//
// Nothing here blocks: the peer object and its cache entry were already built on the registration
// path, and addPeerToRealTimeGroup only writes bits and logs.
IOReturn ItlLLWInterface::rtgPromoteGated(OSObject *, void *arg0, void *, void *, void *)
{
    ItlLLWInterface *self = static_cast<ItlLLWInterface *>(arg0);
    if (!self)
        return kIOReturnBadArgument;
    static int roleArg = -1;
    static int typeArg = -1;
    if (roleArg < 0) {
        int value = 2;
        PE_parse_boot_argn("itlawdlrtgrole", &value, sizeof(value));
        roleArg = value;
        ITL_DIAG(self->setProperty("ItlwmLLWRtgRole", roleArg, 32));
    }
    if (typeArg < 0) {
        int value = 2;
        PE_parse_boot_argn("itlawdlrtgtype", &value, sizeof(value));
        typeArg = value;
        ITL_DIAG(self->setProperty("ItlwmLLWRtgType", typeArg, 32));
    }
    self->rtgPromoteRole = (uint32_t)roleArg;
    self->rtgPromoteType = (uint32_t)typeArg;
    if (self->rtgPromoteManager)
        itlLLWSetRealTimeGroupState(self->rtgPromoteManager, true);
    void *peer = itlAwdlPromotePeerToRtg(self->rtgPromoteManager, self->rtgPromoteMac,
                                         self->rtgPromoteRole, self->rtgPromoteType);
    ITL_DIAG(self->setProperty("AWDL_RTGPromotePeer", (unsigned long long)(uintptr_t)peer, 64));
    if (peer)
        ITL_DIAG(self->setProperty("AWDL_RTGPromoteStage", "promoted"));
    else
        ITL_DIAG(self->setProperty("AWDL_RTGPromoteStage", "no-peer-in-cache"));
    self->rtgPromotedPeer = peer;
    self->rtgPromoted = peer != nullptr;
    self->rtgPromoteStarted = false;
    return kIOReturnSuccess;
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

#if ITL_DIAG_ENABLED
static void rtgWrite32(void *peerManager, uint32_t offset, uint32_t value)
{
    uint8_t *base = *reinterpret_cast<uint8_t **>(reinterpret_cast<uint8_t *>(peerManager) + 0x20);
    if (base)
        *reinterpret_cast<volatile uint32_t *>(base + offset) = value;
}
#endif

// Read-only view of the group fields native keeps for itself (0xfb88 dword / 0xfb8c word / the 16
// bytes around them). The UMI template copies a 14-byte group structure into TLV 0x1f; reading
// these through the manager base is the safe source (peer objects created by the driver do not
// have the native layout that 0x961 lives in).
static void rtgDumpGroupFields(void *peerManager)
{
    uint8_t *base = *reinterpret_cast<uint8_t **>(reinterpret_cast<uint8_t *>(peerManager) + 0x20);
    if (!base) {
        ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("AWDL_RTGGroupBase", "null"));
        return;
    }
    char hex[2 * 16 + 1];
    for (int i = 0; i < 16; ++i) {
        uint8_t byte = *reinterpret_cast<volatile uint8_t *>(base + 0xfb88 + i);
        snprintf(hex + 2 * i, 3, "%02x", byte);
    }
    hex[2 * 16] = '\0';
    ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty("AWDL_RTGGroupBytes", hex));
    ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty(
        "AWDL_RTGGroupDword", (unsigned long long)*reinterpret_cast<volatile uint32_t *>(base + 0xfb88), 64));
    ITL_DIAG(IORegistryEntry::getRegistryRoot()->setProperty(
        "AWDL_RTGGroupWord", (unsigned long long)*reinterpret_cast<volatile uint16_t *>(base + 0xfb8c), 64));
}

bool ItlLLWInterface::injectRtgRegistration()
{
    if (!parent) {
        ITL_DIAG(setProperty("AWDL_RTGSynthStage", "no-parent"));
        return false;
    }
    void *peerManager = itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent));
    if (!peerManager) {
        ITL_DIAG(setProperty("AWDL_RTGSynthStage", "no-peer-manager"));
        return false;
    }
    uint8_t targetMac[6];
    char targetName[33] = {};
    size_t targetLen = 0;
    if (!rtgServedTarget(targetMac, targetName, sizeof(targetName), &targetLen)) {
        ITL_DIAG(setProperty("AWDL_RTGSynthStage", "no-served-peer"));
        return false;
    }
    ITL_DIAG(setProperty("AWDL_RTGSynthTarget", "registration-peer"));
    ITL_DIAG(setProperty("AWDL_RTGSynthNameLen", (uint32_t)targetLen, 32));
    ITL_DIAG(setProperty("AWDL_RTGSynthTargetName", targetName));
    void *peer = itlLLWFindPeer(peerManager, targetMac);
    ITL_DIAG(setProperty("AWDL_RTGSynthPeer", (unsigned long long)(uintptr_t)peer, 64));
    if (!peer) {
        ITL_DIAG(setProperty("AWDL_RTGSynthStage", "no-peer"));
        return false;
    }
    RtgRegistration reg = {};
    reg.version = 1;
    memcpy(reg.addr, targetMac, sizeof(targetMac));
    if (targetLen > sizeof(reg.name))
        targetLen = sizeof(reg.name);
    reg.name_len = static_cast<uint32_t>(targetLen);
    memcpy(reg.name, targetName, targetLen);
    reg.active = 1;
    // RemoteCameraState (0x40) | ContinuityRealTimeGroupState (0x1000). This is what the native
    // Continuity Camera registration carries; 0x1000 selects the realtime group path.
    reg.reserved2[0] = 0x40;
    reg.reserved2[1] = 0x10;

    uint32_t state = rtgRead32(peerManager, 0x102ac);
    ITL_DIAG(setProperty("AWDL_RTGStatePre", state, 32));
    ITL_DIAG(setProperty("AWDL_RTG6b2Pre", rtgRead32(peerManager, 0x6b2), 32));
    ITL_DIAG(setProperty("AWDL_RTGFba2Pre", rtgRead32(peerManager, 0xfba2), 32));
    // Observation build: the native path rewrites this word to 1 before it checks for 2, so seeding
    // it here cannot survive the call. Leave the native state untouched.
    ITL_DIAG(setProperty("AWDL_RTGStateForced", (uint32_t)0, 32));
    uint64_t start = 0;
    clock_get_uptime(&start);
    ITL_DIAG(setProperty("AWDL_RTGSynthStage", "calling-native"));
    IOReturn result = itlLLWSetPeerTrafficRegistration(peerManager, &reg);
    uint64_t end = 0;
    clock_get_uptime(&end);
    uint64_t elapsed = 0;
    absolutetime_to_nanoseconds(end - start, &elapsed);
    ITL_DIAG(setProperty("AWDL_RTGSynthResult", (uint32_t)result, 32));
    ITL_DIAG(setProperty("AWDL_RTGSynthElapsedMs", (uint32_t)(elapsed / 1000000), 32));
    ITL_DIAG(setProperty("AWDL_RTGStatePost", rtgRead32(peerManager, 0x102ac), 32));
    ITL_DIAG(setProperty("AWDL_RTG6b2Post", rtgRead32(peerManager, 0x6b2), 32));
    ITL_DIAG(setProperty("AWDL_RTGFba2Post", rtgRead32(peerManager, 0xfba2), 32));
    IOSleep(200);
    ITL_DIAG(setProperty("AWDL_RTGStatePost200", rtgRead32(peerManager, 0x102ac), 32));
    ITL_DIAG(setProperty("AWDL_RTG6b2Post200", rtgRead32(peerManager, 0x6b2), 32));
    ITL_DIAG(setProperty("AWDL_RTGFba2Post200", rtgRead32(peerManager, 0xfba2), 32));
    ITL_DIAG(setProperty("AWDL_RTGSynthStage", "done"));
    ITL_DIAG(setProperty("AWDL_RTGSynthDone", 1, 32));
    if (result == kIOReturnSuccess) {
        memcpy(rtgRegisteredMac, targetMac, sizeof(rtgRegisteredMac));
        rtgRegisteredValid = true;
    }
    return result == kIOReturnSuccess;
}

bool ItlLLWInterface::setLinkAddress(const uint8_t *address)
{
    if (address == nullptr)
        return false;
    void *pm = parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr;
    ITL_DIAG_ONLY(llwTrace("setLinkAddress", pm, controller));
    ITL_DIAG_ONLY(llwLogSideCarState("pre-link-address", pm, controller));
    // setInterfaceEnable() re-applies the init MAC, so updating only the live
    // ifnet is not enough: keep the init value and the unique id in sync too.
    memcpy(linkAddress, address, sizeof(linkAddress));
    memcpy(uniqueId, address, 6);
    ether_addr mac = {};
    memcpy(mac.octet, address, sizeof(mac.octet));
    itlLLWSetInitMacAddress(this, &mac);
    ITL_DIAG_ONLY(llwLogSideCarState("post-init-mac-link", pm, controller));
    ifnet_t interface = bsdInterface;
    if (interface == nullptr)
        interface = getBSDInterface();
    if (interface == nullptr)
        return false;
    const bool ok = ifnet_set_lladdr(interface, address, 6) == 0;
    ITL_DIAG(setProperty("ItlwmLLWLinkAddressSynced", ok));
    ITL_DIAG_ONLY(llwLogSideCarState("post-link-address", pm, controller));
    return ok;
}

void ItlLLWInterface::free()
{
    tearDown();
    IO80211InfraProtocol::free();
}

void ItlLLWInterface::stage(const char *name)
{
    ITL_DIAG(setProperty("ItlwmLLWStage", name));
    if (controller)
        ITL_DIAG(controller->setProperty("ItlwmLLWStage", name));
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
        ITL_DIAG(setProperty("ItlwmLLWFailure", result, 32));
        if (controller)
            ITL_DIAG(controller->setProperty("ItlwmLLWFailure", result, 32));
        tearDown();
        return result;
    };

    stage("configuring");
    setInterfaceRole(kLowLatencyRole);
    setInterfaceId(kLowLatencyInterfaceId);
    itlLLWSetLowLatencyEnabled(this, true);
    // Before start: for role 2 the family's start takes the peer manager from the parent, and fails without one.
    itlLLWSetParentInterface(this, parent);
    ITL_DIAG_ONLY(void *sidecarProbe = itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)));
    ITL_DIAG_ONLY(llwLogSideCarState("pre-companion", sidecarProbe, controller));
    itlLLWSetCompanion(parent, this);
    companionSet = true;
    ITL_DIAG_ONLY(llwLogSideCarState("post-companion", sidecarProbe, controller));
    itlLLWSetCompanionInterfaceId(this, itlLLWGetInterfaceId(parent));
    ITL_DIAG_ONLY(llwLogSideCarState("post-companion-id", sidecarProbe, controller));

    stage("attaching");
    if (!attach(controller))
        return fail("attach-failed", kIOReturnError);
    attached = true;
    ITL_DIAG_ONLY(llwLogSideCarState("post-attach", sidecarProbe, controller));
    if (!controller->attachInterface(this, controller))
        return fail("controller-attach-failed", kIOReturnError);
    ITL_DIAG_ONLY(llwLogSideCarState("post-controller-attach", sidecarProbe, controller));

    ether_addr mac = address;
    memcpy(linkAddress, address.octet, sizeof(linkAddress));
    itlLLWSetInitMacAddress(this, &mac);
    ITL_DIAG_ONLY(llwLogSideCarState("post-init-mac", sidecarProbe, controller));

    stage("starting");
    if (!IO80211InfraProtocol::start(controller))
        return fail("family-start-failed", kIOReturnError);
    started = true;
    ITL_DIAG_ONLY(llwLogSideCarState("post-start", sidecarProbe, controller));

    stage("allocating");
    // A packet pool, as awdl0 uses on Tahoe (a quantum pool is refused for a network interface).
    const IOSkywalkPacketBufferPool::PoolOptions txOptions = {1024, 1024, 2048, 1, 4096, 0, 0};
    // #155 point 4: 1920x1440 HEVC IDR bursts overflowed a 512-packet pool with 64 descriptors and showed
    // up as ItlwmLLWRxFailed; a 1024-packet pool and 128 descriptors absorb the burst.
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
    ITL_DIAG(setProperty("ItlwmLLWDefaultFrameSizes", (UInt64(get32(0x48)) << 32) | get32(0x4c), 64));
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
    ITL_DIAG_ONLY(llwLogSideCarState("post-register", sidecarProbe, controller));
    for (auto queue : packetQueues)
        queue->enable();
    registerService(kIOServiceAsynchronous);
    setRunningState(false);
    ITL_DIAG(setProperty("ItlwmLLWReceiveRule", UInt64(receiveRule), 32));
    ITL_DIAG(setProperty("ItlwmLLWBSDName", bsdName()));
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
    ITL_DIAG_ONLY(llwTrace("prepareBSD", pm, controller));
    ITL_DIAG_ONLY(llwLogSideCarState("pre-prepare-bsd", pm, controller));
    const IOReturn result = IO80211InfraProtocol::prepareBSDInterface(ifp, flags);
    ITL_DIAG_ONLY(llwLogSideCarState("post-prepare-bsd", pm, controller));
    if (result == kIOReturnSuccess && ifp) {
        bsdInterface = reinterpret_cast<ifnet_t>(ifp);
        const errno_t error = ifnet_set_mtu(bsdInterface, mtu);
        ITL_DIAG(setProperty("ItlwmLLWMtu", mtu, 32));
        ITL_DIAG(setProperty("ItlwmLLWMtuResult", error, 32));
    }
    return result;
}

IOReturn ItlLLWInterface::processBSDCommand(struct __ifnet *ifp, unsigned int command, void *data)
{
    ITL_DIAG_ONLY(llwTrace("processBSDCommand", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller));
    // _IOW('i', 200, ifreq), _IOW('i', 200, ifdrv), _IOWR('i', 201, ifreq), _IOWR('i', 201, ifdrv) and _IOWR('i', 200, ifreq):
    // the values Apple's low latency interface compares against (macOS 26).
    if (command == 0x802069c8 || command == 0x802869c8 || command == 0xc02069c8 || command == 0xc02069c9 ||
        command == 0xc02869c9)
        return EINVAL;
    return IO80211InfraProtocol::processBSDCommand(ifp, command, data);
}

IOReturn ItlLLWInterface::setPowerState(unsigned long state, IOService *device)
{
    ITL_DIAG_ONLY(llwTrace("setPowerState", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller));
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
    ITL_DIAG_ONLY(llwTrace("setInterfaceEnable", pm, controller));
    ITL_DIAG_ONLY(llwLogSideCarState("pre-enable", pm, controller));
    IO80211InfraProtocol::setInterfaceEnable(enable);
    ITL_DIAG_ONLY(llwLogSideCarState("post-enable", pm, controller));
    if (enable) {
        ++enableCalls;
        // The family can re-apply the address it captured at registration
        // (the old awdl0 address) when the stream brings llw0 up. Re-assert
        // the current parent address after that.
        if (bsdInterface != nullptr &&
            memcmp(linkAddress, "\0\0\0\0\0\0", sizeof(linkAddress)) != 0)
        {
            const bool ok = ifnet_set_lladdr(bsdInterface, linkAddress, sizeof(linkAddress)) == 0;
            ITL_DIAG(setProperty("ItlwmLLWEnableReapply", ok));
        }
        reportLinkStatus(3, 0x80);
        ITL_DIAG_ONLY(llwLogSideCarState("post-report-link", pm, controller));
        setLinkState(kIO80211NetworkLinkUp, 1, false, 0, 0);
        ITL_DIAG_ONLY(llwLogSideCarState("post-linkstate", pm, controller));
        applyRealtime(true);
        // The socket is what ch6 is excluded on: it stays up across the stalls where no frame arrives.
        AWDL::setRealtimeSession(uptimeMicroseconds());
        ITL_DIAG_ONLY(llwLogSideCarState("post-apply", pm, controller));
    } else {
        ++disableCalls;
        // A socket that had been carrying frames keeps ch6 out for a grace period after it closes, so the
        // peer's re-connect lands on 149 instead of a channel the listener has already left.
        if (rxDelivered || txForwarded)
            AWDL::holdRealtime(uptimeMicroseconds());
        AWDL::clearRealtimeSession();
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
    ITL_DIAG_ONLY(llwTrace("publish", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller));
    if (realtimeRequested && !realtimeApplied)
        applyRealtime(true);
#if ITL_DIAG_ENABLED
    // The AF-age sample is time-based rather than event-based: the peer is removed on 2 s of
    // silence, so 250 ms granularity is what makes a stall visible before it kills the session.
    static uint64_t lastRtgSampleUS;
    const uint64_t sampleNowUS = uptimeMicroseconds();
    if (sampleNowUS - lastRtgSampleUS >= 250000ULL) {
        lastRtgSampleUS = sampleNowUS;
        void *peerManager = parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr;
        void *probePeer = resolveProbePeer(peerManager);
        if (probePeer)
            rtgSampleNativePeer(this, probePeer);
        rtgSamplePeerManagerGate(this, peerManager);
    }
#endif
    const unsigned events = txCallbacks + rxDelivered + rxFailed + rxWanted;
    if (!force && events - lastPublished < 64)
        return;
    lastPublished = events;
    ITL_DIAG(setProperty("ItlwmLLWEnableCalls", enableCalls, 32));
    ITL_DIAG(setProperty("ItlwmLLWDisableCalls", disableCalls, 32));
    ITL_DIAG(setProperty("ItlwmLLWTxOffered", txOffered, 32));
    ITL_DIAG(setProperty("ItlwmLLWTxForwarded", txForwarded, 32));
    ITL_DIAG(setProperty("ItlwmLLWTxDropped", txDropped, 32));
    ITL_DIAG(setProperty("ItlwmLLWTxCompleteFailed", txCompleteFailed, 32));
    ITL_DIAG(setProperty("ItlwmLLWRxWanted", rxWanted, 32));
    ITL_DIAG(setProperty("ItlwmLLWRxDelivered", rxDelivered, 32));
    ITL_DIAG(setProperty("ItlwmLLWRxFailed", rxFailed, 32));
    ITL_DIAG(setProperty("ItlwmLLWRxAllocFail", rxAllocFail, 32));
    ITL_DIAG(setProperty("ItlwmLLWRxEnqueueFail", rxEnqueueFail, 32));
    ITL_DIAG(setProperty("ItlwmLLWAWDLRxParseBad", awdlRxParseBad, 32));
    ITL_DIAG(setProperty("ItlwmLLWAWDLRxNotOurs", awdlRxNotOurs, 32));
    ITL_DIAG(setProperty("ItlwmLLWAWDLRxSelf", awdlRxSelf, 32));
    ITL_DIAG(setProperty("ItlwmLLWAWDLRxAllocFail", awdlRxAllocFail, 32));
    ITL_DIAG(setProperty("ItlwmLLWAWDLRxPrepFail", awdlRxPrepFail, 32));
    ITL_DIAG(setProperty("ItlwmLLWAWDLRxCopyFail", awdlRxCopyFail, 32));
    ITL_DIAG(setProperty("ItlwmLLWAWDLRxQueueFail", awdlRxQueueFail, 32));
    ITL_DIAG(setProperty("ItlwmLLWAWDLRxDelivered", awdlRxDelivered, 32));
    ITL_DIAG(setProperty("ItlwmLLWAWDLRxDisabled", awdlRxDisabled, 32));
    ITL_DIAG(setProperty("ItlwmLLWAWDLRxMetaOther", awdlRxMetaOther, 32));
    char classes[96];
    snprintf(classes, sizeof(classes), "linklocal %u, uniquelocal %u, multicast %u, other %u",
             txClass[0], txClass[1], txClass[2], txClass[3]);
    ITL_DIAG(setProperty("ItlwmLLWTxDestinations", classes));
    snprintf(classes, sizeof(classes), "linklocal %u, uniquelocal %u, multicast %u, other %u",
             rxClass[0], rxClass[1], rxClass[2], rxClass[3]);
    ITL_DIAG(setProperty("ItlwmLLWRxDestinationsSeen", classes));
}

// Every frame llw0 sends goes into awdl0's ring, to be sent to the same peers on the same schedule. The packet
// is given back to macOS at once: the ring holds a copy.
UInt32 ItlLLWInterface::transmit(IOSkywalkPacket *const *packets, UInt32 count)
{
    ITL_DIAG_ONLY(llwTrace("transmit", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller));
    // #155 point 3: every llw0 frame refreshes the rolling realtime lease.
    AWDL::touchRealtime(llwNowUs());
    // One-shot promotion, executed here on purpose: this is the thread that already hands frames
    // to awdl0 for sending, so native's own send inside addPeerToRealTimeGroup runs in the same
    // context it expects. The receive path and thread_call both panicked.
    if (rtgPromoteArmed && !rtgPromoted && rtgPromoteManager) {
        rtgPromoteArmed = false;
        rtgPromoteStarted = true;
        const IOReturn promoteRet = rtgPromoteGated(nullptr, this, nullptr, nullptr, nullptr);
        ITL_DIAG(setProperty("AWDL_RTGPromoteTxRet", promoteRet, 32));
        rtgPromoteStarted = false;
        if (rtgPromoted) {
            ITL_DIAG(setProperty("ItlwmLLWRealtimeState", "rtg-promoted"));
            ITL_DIAG(rtgDumpGroupFields(rtgPromoteManager));
            // The cached UMI was built before the group had a member; open the re-offer window so
            // the peer receives one that already carries TLV 0x1f.
            itlAwdlOpenUmiResendWindow();
        }
    }
    ++txCallbacks;
    // Read-only sampling of the native peer group record (getRealTimeGroupData area, peer->[0x20]+0x698).
    // It shows whether native writes the RTG TLV it receives from the peer into this record, or whether
    // the values stay as we promoted them. Only published when the bytes actually change.
#if ITL_DIAG_ENABLED
    if ((txCallbacks % 128) == 0) {
        void *txManager = parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr;
        void *txPeer = resolveProbePeer(txManager);
        if (txPeer)
            rtgSampleNativePeer(this, txPeer);
    }
#endif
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
            if (parent && parent->queueCompanionTransmit(frame, length)) {
                ++txForwarded;
            } else {
                ++txDropped;
            }
        }
        // Count must stay below the completion queue's capacity (128, #155 point 2).
        const IOReturn result = itlTxComplete(packetQueues[1], reinterpret_cast<void *const *>(packets + taken), batch, 0);
        if (result != kIOReturnSuccess) {
            ++txCompleteFailed;
            ITL_DIAG(setProperty("ItlwmLLWTxCompleteLastError", result, 32));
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
    ITL_DIAG_ONLY(llwTrace("wants", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller));
    if (!registered)
        return false;
    // Record who is actually streaming to llw0. The camera's traffic registration carries a zero
    // address, so this is the peer the group has to be built around.
    if (view.source && (view.source[0] || view.source[1] || view.source[2] ||
                        view.source[3] || view.source[4] || view.source[5]))
    {
        if (memcmp(view.source, rtgObservedPeer, sizeof(rtgObservedPeer)) != 0) {
            memcpy(rtgObservedPeer, view.source, sizeof(rtgObservedPeer));
            char text[32];
            snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x",
                     view.source[0], view.source[1], view.source[2],
                     view.source[3], view.source[4], view.source[5]);
            ITL_DIAG(setProperty("ItlwmLLWRtgObservedPeer", text));
        }
        rtgObservedPeerValid = true;
        // Native's RTG registration waits for [peerManager+0x102ac] == 2, and the only producer of
        // that state is reportDataPathEvents(69, {MAC,0}) — the event noteUnicastMIAck posts.
        // A camera peer's first frame arrives as an AWDL management frame and the receive path
        // above turns it into that event. A Sidecar peer sends no management frame before the
        // group exists and answers on the data path instead, which we consume here before native
        // can see it. So report the first frame from that peer through the same latch; the call
        // only records it, the work loop posts the event.
        if (parent)
            parent->noteUnicastMIAck(view.source);
    }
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
    ITL_DIAG_ONLY(llwTrace("deliver", parent ? itlLLWGetPeerManager(static_cast<IO80211SkywalkInterface *>(parent)) : nullptr, controller));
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
    bool delivered = false, allocated = false;
    if (pool->allocatePacket(1, &packet, 1) == kIOReturnSuccess && packet) {
        allocated = true;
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
    if (delivered) {
        // #155 point 5: every delivered llw0 packet refreshes the rolling realtime lease. The camera's
        // download-only stretches then keep the send gate and the ch6 excursion out of the schedule.
        AWDL::touchRealtime(uptimeMicroseconds());
        ++rxDelivered;
    } else {
        // #155 point 4: pool exhaustion and Skywalk enqueue pressure are told apart, so a burst that
        // outran the pool is not mistaken for a downstream stall.
        ++rxFailed;
        ++(allocated ? rxEnqueueFail : rxAllocFail);
    }
    publish(false);
    return delivered;
}
#endif