// llw0, the low latency companion of awdl0 (macOS Tahoe, experimental).
//
// Continuity Camera and Sidecar open their media connections with a "low latency" requirement, and macOS serves
// that from a second interface next to awdl0. wifip2pd asks for it with request 293
// (APPLE80211_IOC_COMPANION_SKYWALK_IF_CREATE) on awdl0 right after awdl0 comes up.
//
// Apple builds it on the Wi-Fi interface's class chain (IO80211InfraProtocol, as AppleBCMWLANLowLatencyInterface),
// not on the virtual interface chain awdl0 uses: for role 2 the family's start takes the peer manager from the
// parent interface, and createPeerManager returns nothing for that role. The sequence here follows Apple's
// (read from macOS 26's AppleBCMWLANCoreMac and IO80211Family):
//   role 2, interface id 9, low latency enabled, parent = awdl0, awdl0's companion = this, the companion
//   interface id, awdl0's address, the family's start, then an Ethernet registration with prefix "llw" and flag 4.
//
// The radio has no low latency mode. Frames llw0 sends go into awdl0's transmit ring, to the same peers.
// What arrives for llw0 is decided by a rule on the received frame (itlawdlllwrx), because on Apple's hardware
// that choice is made inside the firmware.
#pragma once
#include <AWDLTargets.hpp>
#if defined(ITL_AWDL_LLW)
#include <Airport/Apple80211.h>
#include <Airport/IOSkywalkQueueFactories.h>
#include <IOKit/IOWorkLoop.h>
#include <kern/thread_call.h>
#include <AWDL/AWDLDataFrame.hpp>

class AWDLInterface;

class ItlLLWInterface : public IO80211InfraProtocol {
    OSDeclareDefaultStructors(ItlLLWInterface)
public:
    // llw0 carries data only: every request handler of the chain answers "unsupported".
#include "AirportLLWHandlers.inc"

    bool init() override;
    void free() override;
    IOReturn setMacAddress(mloAddrArray &) override { return kIOReturnUnsupported; }
    const char *getBSDNamePrefix() override { return "llw"; }
    SInt32 setInterfaceEnable(bool) override;
    // Two traps found bringing this up (macOS 26, confirmed by disassembly):
    // - IO80211InfraInterface::setPowerState runs a block on the interface work loop when the caller isn't on it, and
    //   the request that creates this interface is already holding that loop, so power management waits for the
    //   whole request and the BSD name never appears. The Skywalk part is all this interface needs; the rest is
    //   the Wi-Fi interface's system state report to the firmware.
    // - The ifnet's unique id is the 6-byte MAC, and this interface has awdl0's MAC, so dlil refuses it (EBUSY)
    //   and the BSD client gives up after 50 tries. Apple's own overrides this with an 8-byte id.
    IOReturn setPowerState(unsigned long state, IOService *device) override;
    SInt32 initBSDInterfaceParameters(ifnet_init_eparams *params, sockaddr_dl **address) override;
    // Apple's override refuses the driver-specific ioctls (SIOCSDRVSPEC and SIOCGDRVSPEC, the Apple80211 request path)
    // with EINVAL and leaves the rest to the family.
    IOReturn processBSDCommand(struct __ifnet *ifp, unsigned int command, void *data) override;
    // MTU 1500, as on Apple's own Broadcom hardware: IO80211VirtualInterface::peerToPeerConfigureIfnet (macOS 26,
    // 0xffffff80022a6cfc, reached from configureIfnet at 0xffffff80022a6df8 for every interface role but 6, 8, 9 and 10)
    // sets 1500 when the controller is AppleBCMWLANCore and 1484 for any other; see include/AWDLMtu.hpp. awdl0 carries
    // 1497-byte frames without a refusal at 1500 (14294 of them traced), and llw0's frames go through the same ring.
    // itlawdlllwmtu=1280..1500 chooses another value.
    IOReturn prepareBSDInterface(struct __ifnet *ifp, unsigned int flags) override;
    // Apple's driver answers these from its own queues and pools; the family's defaults return nothing.
    void *getRxCompQueue() override { return packetQueues[3]; }
    void *getTxCompQueue() override { return packetQueues[1]; }
    void *getTxPacketPool() override { return txPool; }
    void *getRxPacketPool() override { return rxPool; }
    int getNumTxQueues() override { return 1; }
    int getTxHeadroom() override { return headroom; }

    // Under the shared controller gate. Configures, starts and registers the interface. On failure everything it
    // did is undone and the object only needs releasing.
    IOReturn bringUp(IO80211Controller *controller, IOWorkLoop *workLoop, AWDLInterface *parent,
                     const ether_addr &address, int receiveRule);
    // Under the shared gate, or after the work loop has stopped. Safe to call twice.
    void tearDown();
    // The name macOS gave the interface, "llw0" unless something else took unit 0.
    const char *bsdName();
    bool isUp() const { return registered; }

    // Under the shared gate. Whether a received AWDL data frame belongs on llw0 rather than awdl0.
    bool wants(const AWDL::DataFrameView &view);
    // Under the shared gate. Hands the frame to macOS on llw0. False when it could not be delivered.
    // Frames are reordered per 802.11 TID before delivery: the radio's A-MPDU completion can
    // report subframes out of order, and AVConference treats that as packet loss.
    bool deliver(const AWDL::DataFrameView &view);
    // awdl0's link address can change after wifip2pd re-elects; llw0 has to follow it.
    bool setLinkAddress(const uint8_t *address);

    // itlawdlllwrx: 0 delivers nothing to llw0 (counts only), 1 delivers frames whose IPv6 destination is a
    // unique local address (fd00::/8).
    enum { ReceiveNone = 0, ReceiveUniqueLocal = 1 };

private:
    static constexpr UInt16 headroom = 0x40;
    enum { kReorderTids = 8, kReorderWindow = 32, kReorderPayloadBytes = 1500 };
    struct ReorderSlot {
        bool valid;
        uint16_t wifiSequence;
        uint16_t ipSequence;
        uint16_t length;
        uint8_t source[6];
        uint8_t destination[6];
        uint8_t minExtension, presence;
        bool rfc1042;
        uint8_t payload[kReorderPayloadBytes];
    };
    struct ReorderState {
        ReorderSlot slots[kReorderWindow];
        uint16_t expected;
        bool haveExpected;
        uint64_t gapStartNs;
    };
    ReorderState reorder[kReorderTids] = {};
    static constexpr uint64_t kReorderGapTimeoutNs = 10ull * 1000 * 1000;
    static UInt32 transmitAction(OSObject *, IOSkywalkTxSubmissionQueue *, IOSkywalkPacket *const *, UInt32, void *);
    static UInt32 receiveSupplyAction(OSObject *, IOSkywalkRxSubmissionQueue *, IOSkywalkPacket *const *, UInt32, void *);
    UInt32 transmit(IOSkywalkPacket *const *, UInt32);
    void noteDestination(const uint8_t *ipv6, size_t length, bool transmitted);
    void applyRealtime(bool enable);
    static void rtgRegistrationThread(thread_call_param_t p0, thread_call_param_t p1);
    // IOCommandGate::Action — runs on the controller work loop, the only context IO80211 accepts
    // our native calls from on this hardware.
    static IOReturn rtgPromoteGated(OSObject *owner, void *arg0, void *arg1, void *arg2, void *arg3);
    bool injectRtgRegistration();
    bool rtgRegistrationStarted = false;
    bool rtgRegistrationDone = false;
    uint64_t rtgLastAttemptUS = 0;
    // Set once the peer was promoted into the native real-time group (peer state bits supplied by
    // the driver, member added by native). Cleared when the session ends.
    bool rtgPromoted = false;
    bool rtgPromoteStarted = false;
    void *rtgPromotedPeer = nullptr;
    // The camera registers with a zero address, so the peer that must enter the group is the one
    // actually transmitting to llw0. wants() only records it; the promotion itself happens in
    // transmit(), on the same thread that hands frames to native for sending.
    uint8_t rtgObservedPeer[6] = {};
    bool rtgObservedPeerValid = false;
    bool rtgPromoteArmed = false;
    // Promotion builds a peer object, so it runs on its own thread call: applyRealtime is also
    // reached from the packet path (publish from wants/deliverNow), where allocating is not allowed.
    // The native peer object is never cached: native frees it as soon as the peer is removed
    // (2 s of silence, or Stop Failure), and a stale pointer read at +0x1b0 panics the machine
    // (Kernel-2026-12-08-201048). Every sample resolves the peer again by address instead.
    void *resolveProbePeer(void *peerManager);
    void *rtgPromoteManager = nullptr;
    uint8_t rtgPromoteMac[6] = {};
    uint32_t rtgPromoteRole = 2;
    uint32_t rtgPromoteType = 2;
    // The target the last successful registration served. A new session (camera -> Sidecar or
    // back) changes the served peer, and the registration is redone for it.
    uint8_t rtgRegisteredMac[6] = {};
    bool rtgRegisteredValid = false;
    void publish(bool force);
    void stage(const char *name);
    bool deliverNow(const AWDL::DataFrameView &view);
    bool deliverSlot(const struct ReorderSlot &slot);
    void drainReorder(struct ReorderState &state);
    struct ReorderState &reorderState(uint8_t tid);

    IO80211Controller *controller = nullptr;   // not retained: it outlives every interface it owns
    AWDLInterface *parent = nullptr;        // not retained: the parent owns this object
    IOWorkLoop *workLoop = nullptr;
    IOSkywalkPacketBufferPool *txPool = nullptr;
    IOSkywalkPacketBufferPool *rxPool = nullptr;
    IOEventSource *packetQueues[4] = {};
    UInt32 addedQueues = 0;
    bool attached = false, started = false, registered = false, companionSet = false;
    // llw0 is only created for Continuity Camera/Sidecar. While its link is up, ask the parent
    // awdl0 peer manager for RealTimeData instead of the ordinary Data schedule.
    bool realtimeRequested = false, realtimeApplied = false;
    unsigned realtimeAttempts = 0;
    int receiveRule = ReceiveNone;
    // Counters. Destination classes are of the IPv6 destination: link-local, unique local, multicast, other.
    unsigned enableCalls = 0, disableCalls = 0;
    unsigned txCallbacks = 0, txOffered = 0, txForwarded = 0, txDropped = 0, txCompleteFailed = 0;
    unsigned txClass[4] = {}, rxClass[4] = {};
    unsigned rxWanted = 0, rxDelivered = 0, rxFailed = 0, rxAllocFail = 0, rxEnqueueFail = 0,
             rxSupplyCallbacks = 0;
    unsigned lastPublished = 0;
    uint32_t mtu = 1500;
    ifnet_t bsdInterface = nullptr;   // llw0's own ifnet; getBSDInterface() can resolve to awdl0
    uint8_t linkAddress[6] = {};      // desired llw0 MAC, re-applied after setInterfaceEnable resets it
    uint8_t uniqueId[8] = {};   // MAC and "ll": the ifnet's unique id, which has to outlive the ifnet
};
#endif