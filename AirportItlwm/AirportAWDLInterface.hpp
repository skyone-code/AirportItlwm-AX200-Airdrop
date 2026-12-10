// Host-facing AWDL control surface.  Radio work is still handled by the
// existing transmit path; this object stores requests and publishes state.
#pragma once
#include <Airport/apple80211_ioctl.h>
#include <Airport/IO80211AWDLProtocol.h>
#include <Airport/IOSkywalkQueueFactories.h>
#include "AWDLRequestedValue.hpp"
#include "AWDLInactiveProtocol.hpp"
#include <AWDL/AWDLTxPass.hpp>
#include <AWDL/AWDLPeerCache.hpp>
#include <IOKit/IOLocks.h>
#include <IOKit/IOTimerEventSource.h>
#include "AirportItlwmDiag.h"

// The virtual surface is fixed by IO80211AWDLProtocol.  Operations this
// experimental interface does not implement share one generated shape so the
// class body stays readable and the reported operation name stays exact.
#define AWDL_UNSUPPORTED_GETTER(method, type) \
    IOReturn method(type) override { return unsupported(#method); }
#define AWDL_UNSUPPORTED_SETTER(method, type) \
    IOReturn method(type) override { return unsupported(#method); }

class ItlLLWInterface;

class AWDLInterface : public IO80211AWDLProtocol {
    OSDeclareDefaultStructors(AWDLInterface)
public:
    struct FrameConfiguration {
        apple80211_awdl_sync_params parameters;
        bool hasRequestedTiming;
        uint8_t address[6];
        size_t templateLength;
        uint8_t staticTLVs[AWDLFrameTemplate::capacity];
    };

    // The caller keeps the interface and controller gate alive.  The returned
    // snapshot owns its bytes and does not start any transport.
    IOReturn copyFrameConfiguration(FrameConfiguration *snapshot);
    void observeDataFrame(const uint8_t *bytes, size_t length);
    void acceptNativeRequests();

    // -awdlpeercache: post chip indications for IO80211's cache requests, then
    // ask IO80211 to cache AWDL data peers. Called from driver timers/work loop.
    void runPeerCache();
    // Post every queued cache indication now. From inside a cache request (`fromRequest`) it
    // completes IO80211Peer's cachedInFw latch within the same call IO80211 made, which is what
    // sendRealTimeUMI checks before it will put an Ensemble UMI on the air (-itlawdlpeercachesync=0
    // restores the work-loop-only posting). Returns true when anything was posted.
    bool flushPeerCacheIndications(bool fromRequest);

    // All transmit-facing calls below require the shared gate.
    bool serviceTransmit();
    bool copyMasterIndication(uint8_t *output, size_t capacity, size_t *written,
                              const uint8_t *execSlots = nullptr);
    bool hasMasterIndication() const { return masterIndicationLength != 0; }

    // -awdlumi: one-shot unicast MI set by setAWDL_OOB_REQUEST; taken by the
    // sync builder.
    bool reofferUnicastMI(uint64_t nowUS);
    bool takeUnicastMI(uint8_t *output, size_t capacity, size_t *written,
                       uint8_t peer[6], uint64_t nowUS,
                       const uint8_t *execSlots = nullptr);
    void noteUnicastMISent();
    // Sidecar's peer sends nothing before its group exists, so the receive-side answer never
    // arrives; once the send window is nearly over this answers with the peer the UMI went to.
    // The camera path is untouched: its iPhone answers inside the window and this never runs.
    void maybePostSyntheticUmiAck();
    void maybePostStopUmiAck();
    // Timer side of the teardown answer. The tick that used to be the only caller
    // (buildAWDLSyncProbe) stops when AWDL stops sending, so the 250 ms answer arrived late and
    // was dropped as stale. A one-shot IOTimerEventSource on this interface's work loop keeps
    // the answer independent of the transmit path.
    void onStopAckTimer();
    void onSteerTimer();
    // -itlawdlafack: a frame just arrived from a peer we sent a unicast MI to, so tell io80211
    // the peer answered it. Broadcom's driver reports that as APPLE80211 message 69 with the
    // peer's MAC and an ack byte; IO80211AWDLPeerManager::processUnicastAfStatus is the only
    // writer of the UMI status word it then reads (2 = start accepted). Without the report,
    // handleEnsembleTrafficReg waits out its three seconds and every Ensemble start fails.
    void noteUnicastMIAck(const uint8_t mac[6]);
    // Reports that answer to io80211. Must run in the work loop: the peer manager dispatches
    // onto a kernel thread and panics if that happens in the receive interrupt.
    void postPendingUnicastMIAck();

    // Convert the oldest queued frame into caller-owned storage. Frames for
    // holdPayloadFor (and every peer in holdList) park instead of blocking all.
    bool popTransmit(uint8_t *output, size_t capacity, size_t *written,
                     const uint8_t *holdPayloadFor, bool holdEverySize = false,
                     const AWDL::TxPassList *pass = nullptr,
                     const AWDL::TxPassList *holdList = nullptr);

    // -awdlamsdutx: take the oldest queued frame only when it is unicast data
    // for destination and fits maxLength, and no frame is parked. Otherwise
    // leave the queue untouched.
    bool popTransmitFor(uint8_t *output, size_t capacity, size_t *written,
                        const uint8_t *destination, size_t maxLength);

    unsigned queuedTransmit() const { return transmitQueued + parkedQueued + llwQueued; }
    unsigned heldShortTransmit() const { return transmitHeldShort; }

    IOReturn initializeNetwork(IO80211Controller *controller, IOWorkLoop *workLoop,
                               const ether_addr &address);
    IOReturn receiveManagementFrame(IO80211Controller *controller,
                                    const uint8_t *frame, size_t length,
                                    uint32_t flags, int32_t rssi);
    void stop(IOService *provider) override;
    void free() override;

    // #13 diagnostics: record who opens/closes this interface and when the BSD
    // interface is prepared or finalised.
    bool handleOpen(IOService *client, IOOptionBits options, void *arg) override;
    void handleClose(IOService *client, IOOptionBits options) override;
#if __IO80211_TARGET == __MAC_15_2
    IOReturn prepareBSDInterface(struct __ifnet *ifp, unsigned int) override;
    void finalizeBSDInterface(struct __ifnet *ifp, unsigned int) override;
#endif

    // Pure in IO80211VirtualInterface on Tahoe and IO80211SkywalkInterface on
    // Sequoia; absent as a virtual on Sonoma.
#if __IO80211_TARGET != __MAC_14_4
    IOReturn setMacAddress(ether_addr &address) override;
#endif

    IOReturn getSSID(apple80211_ssid_data *data) override
    {
        apple80211_ssid_data fallback = {APPLE80211_VERSION, 0, {}};
        return readRequestedOrDefault(requestedSSID, data, fallback);
    }
    IOReturn getCHANNEL(apple80211_channel_data *data) override
    {
        if (!data)
            return kIOReturnBadArgument;
        apple80211_awdl_master_channel request = {};
        const IOReturn result = readRequestedOrDefault(
            requested_AWDL_MASTER_CHANNEL, &request,
            apple80211_awdl_master_channel{APPLE80211_VERSION, 0});
        if (result != kIOReturnSuccess)
            return result;
        bzero(data, sizeof(*data));
        data->version = APPLE80211_VERSION;
        data->channel.version = APPLE80211_VERSION;
        data->channel.channel = request.master_channel;
        data->channel.flags = request.master_channel >= 32
                                  ? (APPLE80211_C_FLAG_5GHZ | APPLE80211_C_FLAG_80MHZ)
                                  : (APPLE80211_C_FLAG_2GHZ | APPLE80211_C_FLAG_20MHZ);
        return kIOReturnSuccess;
    }
    IOReturn getBSSID(apple80211_bssid_data *data) override
    {
        if (!data)
            return kIOReturnBadArgument;
        bzero(data, sizeof(*data));
        data->version = APPLE80211_VERSION;
        // AWDL frames use the fixed multicast BSSID 00:25:00:ff:94:73.
        const uint8_t awdlBSSID[APPLE80211_ADDR_LEN] =
            {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
        memcpy(&data->bssid, awdlBSSID, sizeof(awdlBSSID));
        return kIOReturnSuccess;
    }
    IOReturn getSTATE(apple80211_state_data *data) override
    {
        if (!data)
            return kIOReturnBadArgument;
        bzero(data, sizeof(*data));
        data->version = APPLE80211_VERSION;
        data->state = nativeState.accept ? APPLE80211_S_RUN : APPLE80211_S_INIT;
        return kIOReturnSuccess;
    }
    IOReturn getAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *data) override
    { return readRequested(requested_AWDL_SYNC_PARAMS, data); }
    IOReturn getAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *data) override;
    IOReturn getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(
        apple80211_awdl_extension_state_machine_parameter *data) override
    { return readRequested(requested_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS, data); }
    IOReturn getAWDL_ELECTION_ID(apple80211_awdl_election_id *data) override
    { return readRequested(requested_AWDL_ELECTION_ID, data); }
    IOReturn getAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *data) override
    { return readRequested(requested_AWDL_ELECTION_METRIC, data); }
    IOReturn getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(
        apple80211_awdl_sync_channel_sequence *data) override
    { return readRequested(requested_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE, data); }
    IOReturn getPEER_CACHE_MAXIMUM_SIZE(apple80211_peer_cache_maximum_size *data) override;
    IOReturn getAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *data) override
    { return readRequested(requested_AWDL_MASTER_CHANNEL, data); }
    IOReturn getAWDL_SYNC_STATE(apple80211_awdl_sync_state *data) override
    { return nativeState.getState(data); }
    IOReturn getAWDL_ELECTION_RSSI_THRESHOLDS(
        apple80211_awdl_election_rssi_thresholds *data) override
    { return readRequested(requested_AWDL_ELECTION_RSSI_THRESHOLDS, data); }
    IOReturn getAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *data) override
    { return readRequested(requested_AWDL_PRESENCE_MODE, data); }
    IOReturn getAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *data) override;
    IOReturn getAWDL_DEVICE_CAPABILITIES(
        apple80211_awdl_device_capabilities *data) override;
    IOReturn getAWDL_SECONDARY_MASTER_CHANNEL(
        apple80211_awdl_secondary_master_channel *data) override
    { return readRequested(requested_AWDL_SECONDARY_MASTER_CHANNEL, data); }
    IOReturn getAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *) override;
    IOReturn getAWDL_MIN_RATE(apple80211_awdl_min_rate *data) override
    {
        apple80211_awdl_min_rate fallback = {APPLE80211_VERSION, 0};
        return readRequestedOrDefault(requested_AWDL_MIN_RATE, data, fallback);
    }
    IOReturn getAWDL_ENCRYPTION_TYPE(apple80211_encrypt *data) override
    {
        apple80211_encrypt fallback = {APPLE80211_VERSION, 0};
        return readRequestedOrDefault(requested_AWDL_ENCRYPTION_TYPE, data, fallback);
    }
    IOReturn getAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *data) override
    {
        apple80211_awdl_txcal_period fallback = {APPLE80211_VERSION, 0};
        return readRequestedOrDefault(requested_AWDL_TXCAL_PERIOD, data, fallback);
    }
    IOReturn getAWDL_DEV_STATS(apple80211_awdl_dev_stats *data) override
    {
        if (!nativeState.accept)
            return unsupported("getAWDL_DEV_STATS");
        if (!data)
            return kIOReturnBadArgument;
        // No per-firmware counters are maintained here; report a well-formed
        // zero record so the caller gets the full 0x7c-byte layout.
        bzero(data, sizeof(*data));
        data->version = APPLE80211_VERSION;
        return kIOReturnSuccess;
    }
    IOReturn getAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *data) override
    {
        apple80211_awdl_dfsp_config fallback = {};
        return requestedAWDLDFSPConfig.getOr(data, fallback);
    }
    IOReturn getAWDL_CCA(apple80211_awdl_cca *data) override;
    IOReturn getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES(
        apple80211_awdl_cap *) override;
    IOReturn getLLW_PARAMS(apple80211_llw_params *data) override;

    IOReturn setSSID(apple80211_ssid_data *data) override
    { return storeRequested(requestedSSID, data, "AWDL_SSID"); }
    IOReturn setCHANNEL(apple80211_channel_data *data) override
    {
        if (!data)
            return kIOReturnBadArgument;
        apple80211_awdl_master_channel request = {
            APPLE80211_VERSION, data->channel.channel};
        return storeRequested(requested_AWDL_MASTER_CHANNEL, &request,
                          "AWDL_CHANNEL");
    }
    IOReturn setAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *data) override
    { return storeRequested(requested_AWDL_SYNC_PARAMS, data, "AWDL_SYNC_PARAMS"); }
    IOReturn setAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *data) override;

    // Stored and published read-only as AWDLExtensionRequest. Field order
    // unk1..unk4 is multicast, unicast, action, minimum, decoded from Apple's
    // IO80211/AppleBCMWLAN implementation; nothing acts on it yet.
    IOReturn setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(
        apple80211_awdl_extension_state_machine_parameter *data) override
    {
        IOReturn result = storeRequested(
            requested_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS, data,
            "AWDL_EXTENSION_STATE_MACHINE_PARAMETERS");
        if (data == nullptr || result != kIOReturnSuccess)
            return result;

        char summary[160];
        ++extensionRequestSets;
        snprintf(summary, sizeof(summary),
                 "sets %u; version %u; multicast %u, unicast %u, action %u, minimum %u",
                 extensionRequestSets, data->version, data->unk1, data->unk2,
                 data->unk3, data->unk4);
        setProperty("AWDLExtensionRequest", summary);
        return result;
    }

    IOReturn setAWDL_ELECTION_ID(apple80211_awdl_election_id *data) override
    { return storeRequested(requested_AWDL_ELECTION_ID, data, "AWDL_ELECTION_ID"); }
    IOReturn setAWDL_BSSID(apple80211_awdl_bssid *data) override
    { return storeRequested(requestedBSSID, data, "AWDL_BSSID"); }
    IOReturn setAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *data) override
    { return storeRequested(requested_AWDL_ELECTION_METRIC, data, "AWDL_ELECTION_METRIC"); }
    IOReturn setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(
        apple80211_awdl_sync_channel_sequence *data) override;
    IOReturn setAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *data) override;
    IOReturn setAWDL_SYNC_STATE(apple80211_awdl_sync_state *data) override;
    IOReturn setAWDL_ELECTION_RSSI_THRESHOLDS(
        apple80211_awdl_election_rssi_thresholds *data) override;
    IOReturn setAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *data) override
    { return storeRequested(requested_AWDL_PRESENCE_MODE, data, "AWDL_PRESENCE_MODE"); }
    IOReturn setPEER_CACHE_CONTROL(apple80211_peer_cache_control *) override;
    IOReturn setAWDL_OOB_REQUEST(apple80211_awdl_oob_request *) override;
    IOReturn setAWDL_SYNC_FRAME_TEMPLATE(
        apple80211_awdl_sync_frame_template *data) override;
    IOReturn setAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *) override;
    IOReturn setAWDL_PEER_TRAFFIC_REGISTRATION(
        apple80211_awdl_peer_traffic_registration *) override;
    IOReturn setAWDL_SECONDARY_MASTER_CHANNEL(
        apple80211_awdl_secondary_master_channel *data) override;
    IOReturn setAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *) override;
    IOReturn setAWDL_MIN_RATE(apple80211_awdl_min_rate *data) override
    { return storeRequested(requested_AWDL_MIN_RATE, data, "AWDL_MIN_RATE"); }
    AWDL_UNSUPPORTED_SETTER(setAWDL_ENCRYPTION_KEYS, apple80211_key *)
    IOReturn setAWDL_ENCRYPTION_TYPE(apple80211_encrypt *data) override
    { return storeRequested(requested_AWDL_ENCRYPTION_TYPE, data, "AWDL_ENCRYPTION_TYPE"); }
    IOReturn setAWDL_OOB_AUTO_REQUEST(apple80211_awdl_oob_request *) override;
    IOReturn setAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *data) override
    { return storeRequested(requested_AWDL_TXCAL_PERIOD, data, "AWDL_TXCAL_PERIOD"); }
    IOReturn setAWDL_AWDL_ADVERTISERS(awdl_peer_advert_add *) override;
    IOReturn setAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *data) override
    { return requestedAWDLDFSPConfig.set(data); }
    IOReturn setAWDL_DFSP_UCSA_CONFIG(apple80211_awdl_dfsp_ucsa_config *data) override
    { return requestedAWDLDFSPUCSAConfig.set(data); }
    IOReturn setCOMPANION_SKYWALK_IF_CREATE(
        apple80211_companion_skywalk_if_create *data) override;
    AWDL_UNSUPPORTED_SETTER(setAWDL_OOB_SEC_PAYLOAD_REQUEST, apple80211_awdl_af_sec_payload_request *)
    IOReturn setLLW_PARAMS(apple80211_llw_params *data) override;
    IOReturn setTX_RATE(apple80211_tx_rate *data) override
    { return storeRequested(requestedTXRate, data, "TX_RATE"); }
    IOReturn setP2P_COEX_PROTECTION(apple80211_p2p_coex_protection *) override;
    IOReturn setPSF_DWELL(apple80211_awdl_psf_dwell_params *data) override
    { return storeRequested(requestedPSFDwell, data, "PSF_DWELL"); }
#if __IO80211_TARGET != __MAC_14_4
    IOReturn setAWDL_CONFIG(apple80211_awdl_config_request *data) override
    { return requestedAWDLConfig.set(data); }
#endif
    IOReturn setAWDL_RTG_PEER_STATS_CONFIG(apple80211_rtg_peer_stats_cfg *) override;

private:
    void noteClientEvent(const char *what, IOService *client, long result,
                         bool trace);
    static constexpr unsigned clientEventCapacity = 12;
    char clientEvents[clientEventCapacity][200] = {};
    unsigned clientEventCount = 0;

    // Sidecar/LLW companion: role 9, type 2, BSD name "llw". The native
    // controller stores this pointer and assigns its interface id back to AWDL.
    ItlLLWInterface *companionInterface = nullptr;
    uint32_t companionCreateRequests = 0;
    uint32_t companionDestroyRequests = 0;
    uint32_t companionLastResult = 0;
    void destroyCompanion();

    // Desired host settings only; no active radio schedule is implied.
    IOLock *configurationLock = nullptr;

    // Allocate on first use without racing; every caller then has the same lock.
    IOLock *ensureConfigurationLock()
    {
        if (configurationLock != nullptr)
            return configurationLock;

        IOLock *candidate = IOLockAlloc();
        if (candidate == nullptr)
            return nullptr;

        void *volatile *slot =
            reinterpret_cast<void *volatile *>(&configurationLock);
        if (OSCompareAndSwapPtr(nullptr, candidate, slot))
            return candidate;

        IOLockFree(candidate);
        return configurationLock;
    }

    AWDLFrameTemplate frameTemplate;
    uint8_t localFrameAddress[6] = {};
    bool dataCopyProbeEnabled = false;
    unsigned dataCopyAttempts = 0, dataCopySuccess = 0;
    bool dataDeliverEnabled = false;
    unsigned dataDelivered = 0, dataDeliverFailed = 0;
    unsigned transmitCallbacks = 0, transmitPackets = 0, receiveSupplyCallbacks = 0;
    bool transmitSampled = false;
    void noteTransmit(IOSkywalkPacket *const *, UInt32);
    void noteQueueState(const char *);
    UInt32 acceptTransmit(IOSkywalkPacket *const *, UInt32);

    // Each queued frame is a copy. next/order describe parked frames of one
    // peer: the next frame in that peer's list, and the parking order.
    struct TransmitFrame {
        uint16_t length;
        uint16_t next;
        uint32_t order;
        bool llw = false;
        uint8_t bytes[1514];
    };

    // Queue one plain RFC 1042 frame from llw0 into awdl0's transmit ring.
public:
    bool queueCompanionTransmit(const uint8_t *ethernet, size_t length);
    // Queue a raw 802.11 action frame from IO80211's action-frame path. These
    // bypass the Ethernet/peer queue and are sent unchanged ahead of data.
    bool queueActionFrame(const uint8_t *frame, size_t length);
private:

    static constexpr unsigned actionFrameCapacity = 8;
    static constexpr size_t actionFrameBytes = 1514;
    struct ActionFrameSlot {
        uint16_t length;
        uint8_t bytes[actionFrameBytes];
    };
    ActionFrameSlot actionFrames[actionFrameCapacity] = {};
    unsigned actionHead = 0, actionQueued = 0, actionAccepted = 0,
             actionDropped = 0;

    // #155 point 2: llw0's frames get their own FIFO, drained ahead of awdl0's bulk ring, so a camera
    // frame never waits behind a stack of AirDrop frames. The llw0 stream is paced by the phone's RTCP
    // feedback; a full FIFO drops like a real NIC would, and the sender's transport reads it as loss.
    static constexpr unsigned llwFrameCapacity = 128;
    static constexpr size_t llwFrameBytes = 1514;
    struct LlwFrameSlot {
        uint16_t length;
        uint8_t bytes[llwFrameBytes];
    };
    LlwFrameSlot llwFrames[llwFrameCapacity] = {};
    unsigned llwHead = 0, llwQueued = 0, llwDropped = 0, llwPopped = 0;
public:
    unsigned queuedCompanion() const { return llwQueued; }
private:

    // awdltxqueue=N, 128..4096 frames held while the radio cannot send.
    // A full queue drops; the sender's transport treats that as loss.
    static constexpr unsigned transmitFrameCapacity = 4096;
    static constexpr unsigned transmitFrameDefault = 128;
    unsigned transmitFrameCount = transmitFrameDefault;
    TransmitFrame *transmitFrames = nullptr;

    // Keep the allocation size separate: a second initialization may change
    // transmitFrameCount.
    size_t transmitFramesBytes = 0;
    unsigned transmitHead = 0, transmitQueued = 0, transmitDropped = 0,
             transmitAccepted = 0;
    unsigned transmitHeldShort = 0;
    unsigned transmitPopped = 0, transmitHeldMark = 0;
    IOSkywalkPacket *transmitDone[transmitFrameCapacity] = {};
    unsigned transmitDoneCount = 0, transmitCompleted = 0,
             transmitLastPublished = 0;
    void drainTransmitDone();
    uint32_t transmitDepthBins[9] = {};
    uint16_t transmitSequence = 0;

    // Frames for the peer the radio currently holds leave the FIFO in order,
    // so later frames for other peers continue to go. They are replayed first
    // once that peer is released; newer frames for it join the same list.
    static constexpr unsigned parkedFrameMax = 2048;
    unsigned parkedFrameCount = 0;
    TransmitFrame *parkedFrames = nullptr;
    unsigned parkedHead = 0, parkedQueued = 0, parkedPeak = 0,
             transmitParked = 0, transmitPassed = 0;
    uint8_t parkedPeer[6] = {};

    // Several peers may park at once. Each peer's frames form an ordered list
    // through the ring; taking one from the middle leaves a length-0 hole that
    // is reused after the head passes it. parkedUsed counts occupied slots,
    // empty ones included; parkedQueued counts live frames.
    static constexpr unsigned parkedPeerMax = 12;
    struct ParkedPeer {
        uint8_t addr[6];
        uint16_t first, last;
        uint32_t count;
    };
    ParkedPeer parkedPeerTable[parkedPeerMax] = {};
    unsigned parkedPeerCount = 0, parkedUsed = 0, parkedTableFull = 0;
    uint32_t parkedSerial = 0;

    bool dataTransmitEnabled = false;
    AWDLNativeState nativeState;
    unsigned oobRequests = 0;
#if __IO80211_TARGET != __MAC_14_4
    unsigned addressSetCalls = 0;
#endif
    bool oobSampled = false, debugFlagsSet = false, debugFlagsWanted = false;
    IOReturn noteOobRequest(const apple80211_awdl_oob_request *, const char *);

    // Native 25G241 layout: length at +0x28, pointer at +0x30 to peer-manager
    // storage of at most 0x4b0 bytes.
    void storeMasterIndication(const apple80211_awdl_oob_request *);
    uint8_t masterIndication[0x4b0] = {};
    size_t masterIndicationLength = 0;
    bool masterIndicationEnabled = false;
    uint16_t masterIndicationSampledLength = 0;
    unsigned masterIndicationUpdates = 0, masterIndicationRejected = 0;

    // Latest unicast MI request; a newer request replaces an unsent one.
    bool buildMITLVs(const uint8_t *mi, size_t miLength, uint8_t *output,
                     size_t capacity, size_t *written, const uint8_t *execSlots);
    void storeUnicastMI(const apple80211_awdl_oob_request *);
    void publishUnicastMI();
    uint8_t umiBody[0x4b0] = {};
    // Second copy of the same body, kept so the sync builder can re-offer the request to a peer that
    // has not answered yet instead of dropping it after the single pass macOS asks for.
    uint8_t umiCacheBody[0x4b0] = {};
    size_t umiCacheLength = 0;
    uint64_t umiCacheAtUS = 0;
    size_t umiLength = 0;
    uint8_t umiPeer[6] = {};
    uint64_t umiAtUS = 0;
    unsigned umiRequests = 0, umiRejected = 0, umiReplaced = 0, umiSent = 0,
             umiStale = 0, umiBuildFailed = 0, umiOnDwell = 0;
    // -itlawdlafack: who the last unicast MI went to and how long its answer is still expected.
    // Arming on send and disarming on the first frame from that peer keeps the report one-to-one
    // with an actual exchange instead of firing on every sync frame the peer emits.
    uint8_t umiAckPeer[6] = {};
    uint64_t umiAckUntilUS = 0;
    uint8_t umiAckPending[6] = {};
    volatile bool umiAckPendingValid = false;
    unsigned umiAckPosts = 0;

    // Teardown side of the same answer: native sends the stop UMI, sets WAIT and waits 3 s for
    // EnsembleUMIStatusDone. Only the peer's AF status moves the ensemble word to 2, and a stop
    // carries no data frame, so the answer is posted from the periodic tick once the wait runs.
    uint8_t umiStopAckPeer[6] = {};
    uint64_t umiStopAckAtUS = 0;
    unsigned umiStopAckPosts = 0;
    // One-shot 250 ms source for that answer, created in initializeNetwork on the interface work
    // loop. Arms/fires are counted so a missing answer can be pinned on the timer itself.
    IOTimerEventSource *stopAckTimer = nullptr;
    // -itlawdlstopack=1 arms the 250 ms teardown answer; off by default (§18 needs no extra
    // answer and a late post is the stray answer withdrawn on 12-08).
    bool stopAckEnabled = false;
    // Steering keep-alive (issue155j): re-arms native's one-shot latch once a second while the group
    // is live, so monitorAWDLState keeps refreshing [pm+0x10298] and never times steering out.
    // -itlawdlsteerkip=0 disables it.
    IOTimerEventSource *steerTimer = nullptr;
    bool steerKeepAliveEnabled = true;
    unsigned steerLatchArms = 0;
    unsigned steerLatchIdle = 0;
    unsigned stopAckTimerArms = 0;
    unsigned stopAckTimerFires = 0;
    // Answers that came from the send-window fallback instead of a frame from the peer.
    unsigned umiAckSynth = 0;

    uint32_t afTxModeValue = 0;
    AWDLRequestedValue<apple80211_ssid_data> requestedSSID;
    AWDLRequestedValue<apple80211_tx_rate> requestedTXRate;
    AWDLRequestedValue<apple80211_awdl_psf_dwell_params> requestedPSFDwell;
    AWDLOpaqueValue<apple80211_awdl_dfsp_config> requestedAWDLDFSPConfig;
    AWDLOpaqueValue<apple80211_awdl_dfsp_ucsa_config> requestedAWDLDFSPUCSAConfig;
    AWDLOpaqueValue<apple80211_awdl_config_request> requestedAWDLConfig;
    AWDLRequestedValue<apple80211_awdl_bssid> requestedBSSID;
    AWDLRequestedValue<apple80211_awdl_sync_params>
        requested_AWDL_SYNC_PARAMS;
    AWDLRequestedValue<apple80211_awdl_extension_state_machine_parameter>
        requested_AWDL_EXTENSION_STATE_MACHINE_PARAMETERS;
    AWDLRequestedValue<apple80211_awdl_election_id>
        requested_AWDL_ELECTION_ID;
    AWDLRequestedValue<apple80211_awdl_election_metric>
        requested_AWDL_ELECTION_METRIC;
    AWDLRequestedValue<apple80211_awdl_sync_channel_sequence>
        requested_AWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE;
    AWDLRequestedValue<apple80211_awdl_master_channel>
        requested_AWDL_MASTER_CHANNEL;
    AWDLRequestedValue<apple80211_awdl_secondary_master_channel>
        requested_AWDL_SECONDARY_MASTER_CHANNEL;
    AWDLRequestedValue<apple80211_awdl_election_rssi_thresholds>
        requested_AWDL_ELECTION_RSSI_THRESHOLDS;
    AWDLRequestedValue<apple80211_awdl_presence_mode>
        requested_AWDL_PRESENCE_MODE;
    AWDLRequestedValue<apple80211_awdl_min_rate>
        requested_AWDL_MIN_RATE;
    AWDLRequestedValue<apple80211_encrypt>
        requested_AWDL_ENCRYPTION_TYPE;
    AWDLRequestedValue<apple80211_awdl_txcal_period>
        requested_AWDL_TXCAL_PERIOD;
    AWDLRequestedValue<apple80211_llw_params> requestedLLWParams;

    template <typename T>
    IOReturn storeRequested(AWDLRequestedValue<T> &slot, const T *data,
                            const char *name)
    {
        ITL_DIAG(IOLog("AirportItlwm: AWDL set %s #%u\n", name, ++awdlSetterCalls));
        IOLock *gate = configurationLock;
        if (gate == nullptr)
            return kIOReturnNotReady;

        IOLockLock(gate);
        const IOReturn outcome = slot.set(data);
        IOLockUnlock(gate);

        if (outcome == kIOReturnSuccess)
            setProperty("AWDLLastStoredRequest", name);
        return outcome;
    }

    template <typename T>
    IOReturn readRequested(const AWDLRequestedValue<T> &slot, T *data)
    {
        IOLock *gate = configurationLock;
        if (gate == nullptr)
            return kIOReturnNotReady;

        IOLockLock(gate);
        const IOReturn outcome = slot.get(data);
        IOLockUnlock(gate);
        return outcome;
    }

    // Same as readRequested, but a never-set slot yields a stable default.
    // macOS probes several of these before issuing the matching setter.
    template <typename T>
    IOReturn readRequestedOrDefault(const AWDLRequestedValue<T> &slot, T *data,
                                    const T &fallback)
    {
        IOLock *gate = configurationLock;
        if (gate == nullptr)
            return kIOReturnNotReady;

        IOLockLock(gate);
        const IOReturn outcome = slot.getOr(data, fallback);
        IOLockUnlock(gate);
        return outcome;
    }

    // Published only; the listener does not follow these requests yet.
    uint32_t requestedSequenceSets = 0;
    uint32_t extensionRequestSets = 0;
    void publishRequestedSequence();
    void releaseNetworkResources();

    static UInt32 rejectTransmit(OSObject *, IOSkywalkTxSubmissionQueue *,
                                 IOSkywalkPacket *const *, UInt32, void *);
    static UInt32 deferReceive(OSObject *, IOSkywalkRxSubmissionQueue *,
                               IOSkywalkPacket *const *, UInt32, void *);
    IOSkywalkPacketBufferPool *txPool = nullptr;
    IOSkywalkPacketBufferPool *rxPool = nullptr;
    IOEventSource *packetQueues[4] = {};
    IOWorkLoop *queueWorkLoop = nullptr;
    UInt32 addedQueues = 0;
    bool nativeStarted = false;
    bool registrationAttempted = false;
    uint32_t managementSubmissions = 0;

    // Sidecar real-time group requests (#42). The structures are opaque here; the point is
    // to keep IO80211's state machine alive instead of failing the registration outright.
    uint32_t p2pCoexProtectionRequests = 0, rtgStatsConfigRequests = 0, rtgTrafficRegistrations = 0;
    bool rtgTrafficRegistered = false;

    // peer-cache requests from IO80211, accepted only with -awdlpeercache.
    bool peerCacheAccept = false;
    uint32_t peerCacheAdds = 0, peerCacheDeletes = 0, peerCacheOther = 0,
             peerCacheRefused = 0, peerCacheUpdates = 0;
    // Indications posted from inside a request vs from the work loop, and how many requests arrived
    // while the peer was still not answered. Only used to print the cache path in AWDL_PeerCache.
    uint32_t peerCacheInline = 0, peerCachePass = 0;
    // -awdlpeercache: ask for data peers and answer with chip indications.
    // -awdlnopeercachereq disables only the asking side.
    bool peerCacheAsk = false;
    AWDL::PeerCacheRequests peerCache{};
    // Last IO80211 request for AWDL_PeerCache; only the address tail is kept.
    uint32_t peerCacheLastOp = 0, peerCacheLastVersion = 0;
    uint8_t peerCacheLastPeer[2] = {};
    void publishPeerCache();

    IOReturn unsupported(const char *operation)
    {
        ITL_DIAG(IOLog("AirportItlwm: AWDL refused %s #%u\n", operation, ++awdlRefusedCalls));
        setProperty("AWDLLastUnsupported", operation);
        return kIOReturnUnsupported;
    }

    uint32_t awdlSetterCalls = 0;
    uint32_t awdlRefusedCalls = 0;
    uint32_t awdlDevCapsQueries = 0;
};

#undef AWDL_UNSUPPORTED_GETTER
#undef AWDL_UNSUPPORTED_SETTER
