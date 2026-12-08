//
//  AirportItlwmSkywalkInterface.cpp
//  AirportItlwm-Sonoma
//
//  Created by qcwap on 2023/6/27.
//  Copyright © 2023 钟先耀. All rights reserved.
//
#include "SkyCountedCopy.hpp"
#include "AirportItlwmV2.hpp"
#include "AirportItlwmSkywalkInterface.hpp"
#if defined(AWDL_NATIVE)
#include "AirportAWDLInterface.hpp"
#endif
#include <sys/CTimeout.hpp>
#include <libkern/c++/OSMetaClass.h>
#include <crypto/sha1.h>
#include <net80211/ieee80211_node.h>
#include <net80211/ieee80211_ioctl.h>
#include <net80211/ieee80211_priv.h>
#include "AirportItlwmDiag.h"

#ifdef AIRPORT_WCL
extern IOCommandGate *_fCommandGate;
#endif

#define super IO80211InfraProtocol
OSDefineMetaClassAndStructors(AirportItlwmSkywalkInterface, IO80211InfraProtocol);

const char *hexdump(uint8_t *buf, size_t len)
{
    const ssize_t str_len = static_cast<ssize_t>(len) * 3 + 1;
    char *str = static_cast<char *>(IOMalloc(str_len));
    if (str == nullptr)
        return nullptr;
    char *cursor = str;
    for (size_t i = 0; i < len; i++)
    {
        snprintf(cursor, (len - i) * 3, "%02x ", buf[i]);
        cursor += 3;
    }
    str[MAX(str_len - 2, 0)] = '\0';
    return str;
}

static int ieeeChanFlag2appleScanFlagVentura(int flags)
{
    int ret = APPLE80211_C_FLAG_ACTIVE | APPLE80211_C_FLAG_20MHZ;
    if (flags & IEEE80211_CHAN_2GHZ)
        ret |= APPLE80211_C_FLAG_2GHZ;
    if (flags & IEEE80211_CHAN_5GHZ)
        ret |= APPLE80211_C_FLAG_5GHZ;
    return ret;
}

static int bandAndCaFlags(int flags)
{
    int ret = 0;
    if (flags & IEEE80211_CHAN_2GHZ)
        ret |= APPLE80211_C_FLAG_2GHZ;
    if (flags & IEEE80211_CHAN_5GHZ)
        ret |= APPLE80211_C_FLAG_5GHZ;
    if (!(flags & IEEE80211_CHAN_PASSIVE))
        ret |= APPLE80211_C_FLAG_ACTIVE;
    if (flags & IEEE80211_CHAN_DFS)
        ret |= APPLE80211_C_FLAG_DFS;
    return ret;
}

static int widthFlagsFromChanFlags(int flags)
{
    if (flags & IEEE80211_CHAN_VHT)
    {
        int width = 0;
        if ((flags & IEEE80211_CHAN_VHT160) || (flags & IEEE80211_CHAN_VHT80_80))
            width |= APPLE80211_C_FLAG_160MHZ;
        if (flags & IEEE80211_CHAN_VHT80)
            width |= APPLE80211_C_FLAG_80MHZ;
        return width;
    }
    if ((flags & IEEE80211_CHAN_HT40) && (flags & IEEE80211_CHAN_HT))
    {
        int width = APPLE80211_C_FLAG_40MHZ;
        if (flags & IEEE80211_CHAN_HT40U)
            width |= APPLE80211_C_FLAG_EXT_ABV;
        return width;
    }
    if (flags & IEEE80211_CHAN_HT20)
        return APPLE80211_C_FLAG_20MHZ;
    if ((flags & IEEE80211_CHAN_CCK) || (flags & IEEE80211_CHAN_OFDM))
        return APPLE80211_C_FLAG_10MHZ;
    return 0;
}

static int widthFlagsFromBw(int bw, int flags)
{
    switch (bw)
    {
    case IEEE80211_CHAN_WIDTH_80P80:
    case IEEE80211_CHAN_WIDTH_160:
        return APPLE80211_C_FLAG_160MHZ;
    case IEEE80211_CHAN_WIDTH_80:
        return APPLE80211_C_FLAG_80MHZ;
    case IEEE80211_CHAN_WIDTH_40:
    {
        int width = APPLE80211_C_FLAG_40MHZ;
        if (flags & IEEE80211_CHAN_HT40U)
            width |= APPLE80211_C_FLAG_EXT_ABV;
        return width;
    }
    case IEEE80211_CHAN_WIDTH_20:
        return APPLE80211_C_FLAG_20MHZ;
    default:
        if (flags & IEEE80211_CHAN_HT20)
            return APPLE80211_C_FLAG_20MHZ;
        if ((flags & IEEE80211_CHAN_CCK) || (flags & IEEE80211_CHAN_OFDM))
            return APPLE80211_C_FLAG_10MHZ;
        return 0;
    }
}

static int ieeeChanFlag2apple(int flags, int bw)
{
    int ret = bandAndCaFlags(flags);
    ret |= (bw == -1) ? widthFlagsFromChanFlags(flags) : widthFlagsFromBw(bw, flags);
    return ret;
}

// The auth type a join request is handled as. This build doesn't support WPA3; it announces it in
// the card capabilities and joins WPA2/WPA3 transition networks as WPA2.
static uint32_t effectiveAuthUpper(uint32_t authtype_upper)
{
#ifndef AIRPORT_WCL
    const struct
    {
        uint32_t src;
        uint32_t add;
    } kWpa3Map[] = {
        {APPLE80211_AUTHTYPE_WPA3_SAE, APPLE80211_AUTHTYPE_WPA2_PSK},
        {APPLE80211_AUTHTYPE_WPA3_FT_SAE, APPLE80211_AUTHTYPE_WPA2_PSK},
        {APPLE80211_AUTHTYPE_WPA3_ENTERPRISE, APPLE80211_AUTHTYPE_WPA2},
        {APPLE80211_AUTHTYPE_WPA3_FT_ENTERPRISE, APPLE80211_AUTHTYPE_WPA2},
    };
    for (size_t k = 0; k < sizeof(kWpa3Map) / sizeof(kWpa3Map[0]); ++k)
    {
        if (authtype_upper == kWpa3Map[k].src)
            authtype_upper |= kWpa3Map[k].add;
    }
#endif
    return authtype_upper;
}

// Every reason to refuse a join, checked before anything is changed (audit F01): a refusal halfway
// through used to leave RSN off and the new SSID set, so the driver would join an open network of
// that name. Caller lengths are copied into fixed fields: the SSID into 32 bytes, the PSK as
// exactly 32 bytes (P-R04), the WEP key index into a 4-entry array.
static bool joinPayloadOutOfRange(const uint8_t *ssid, uint32_t ssid_len, const uint8_t *key,
                                  uint32_t key_len, int key_index)
{
    return (ssid_len && !ssid) || ssid_len > IEEE80211_NWID_LEN ||
           key_len > APPLE80211_KEY_BUFF_LEN || (key_len && !key) || key_index < 0 ||
           key_index >= IEEE80211_WEP_NKID;
}

static bool joinIsPskFamily(uint32_t upper)
{
    return upper & (APPLE80211_AUTHTYPE_WPA_PSK | APPLE80211_AUTHTYPE_WPA2_PSK |
                    APPLE80211_AUTHTYPE_SHA256_PSK);
}

static bool associateRequestValid(const uint8_t *ssid, uint32_t ssid_len, uint32_t authtype_lower,
                                  uint32_t authtype_upper, const uint8_t *key, uint32_t key_len,
                                  int key_index)
{
    if (joinPayloadOutOfRange(ssid, ssid_len, key, key_len, key_index))
    {
        XYLog("associateSSID: refused, ssid_len=%u key_len=%u key_index=%d\n", ssid_len, key_len,
              key_index);
        return false;
    }
    if (authtype_lower == APPLE80211_AUTHTYPE_SHARED)
    {
        XYLog("associateSSID: refused, shared key authentication is not supported\n");
        return false;
    }
    const uint32_t upper = effectiveAuthUpper(authtype_upper);
    if (joinIsPskFamily(upper) && (!key || key_len != 32))
    {
        XYLog("associateSSID: PSK refused, key_len=%u\n", key_len);
        return false;
    }
    return true;
}

/* Wipe whatever the previous association left behind before the new request is staged. */
static void resetJoinState(struct ieee80211com *ic)
{
    ieee80211_disable_rsn(ic);
    ieee80211_disable_wep(ic);
    explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
    ic->ic_flags &= ~IEEE80211_F_PSK;
}

static void copyJoinSsid(struct ieee80211com *ic, const uint8_t *ssid, uint32_t ssid_len)
{
    memset(ic->ic_des_essid, 0, IEEE80211_NWID_LEN);
    memcpy(ic->ic_des_essid, ssid, ssid_len);
    ic->ic_des_esslen = ssid_len;
}

static void applyJoinBssid(struct ieee80211com *ic, const struct ether_addr &bssid)
{
    const uint8_t *cursor = bssid.octet;
    const uint8_t *stop = cursor + IEEE80211_ADDR_LEN;
    bool allZero = true;
    for (; cursor < stop; ++cursor)
        allZero = allZero && (*cursor == 0);
    if (allZero)
    {
        memset(ic->ic_des_bssid, 0, IEEE80211_ADDR_LEN);
        ic->ic_flags &= ~IEEE80211_F_DESBSSID;
    }
    else
    {
        IEEE80211_ADDR_COPY(ic->ic_des_bssid, bssid.octet);
        ic->ic_flags |= IEEE80211_F_DESBSSID;
    }
}

static bool joinInWpaFamily(uint32_t upper)
{
    return upper & (APPLE80211_AUTHTYPE_WPA | APPLE80211_AUTHTYPE_WPA_PSK |
                    APPLE80211_AUTHTYPE_WPA2 | APPLE80211_AUTHTYPE_WPA2_PSK |
                    APPLE80211_AUTHTYPE_SHA256_PSK | APPLE80211_AUTHTYPE_SHA256_8021X);
}

static bool joinInPskFamily(uint32_t upper)
{
    return upper & (APPLE80211_AUTHTYPE_WPA_PSK | APPLE80211_AUTHTYPE_WPA2_PSK |
                    APPLE80211_AUTHTYPE_SHA256_PSK);
}

static bool joinInEnterpriseFamily(uint32_t upper)
{
    return upper & (APPLE80211_AUTHTYPE_WPA | APPLE80211_AUTHTYPE_WPA2 |
                    APPLE80211_AUTHTYPE_SHA256_8021X);
}

static void stageJoinPsk(struct ieee80211com *ic, struct ieee80211_wpaparams *wpa, const uint8_t *key)
{
    wpa->i_akms |= IEEE80211_WPA_AKM_PSK | IEEE80211_WPA_AKM_SHA256_PSK;
    wpa->i_enabled = 1;
    memcpy(ic->ic_psk, key, sizeof(ic->ic_psk));
    ic->ic_flags |= IEEE80211_F_PSK;
    ieee80211_ioctl_setwpaparms(ic, wpa);
}

static void stageJoinEnterprise(struct ieee80211com *ic, struct ieee80211_wpaparams *wpa)
{
    wpa->i_akms |= IEEE80211_WPA_AKM_8021X | IEEE80211_WPA_AKM_SHA256_8021X;
    wpa->i_enabled = 1;
    ieee80211_ioctl_setwpaparms(ic, wpa);
}

static void stageJoinWep(struct ieee80211com *ic, struct ieee80211_nwkey *nwkey,
                         uint8_t *key, size_t key_len, int key_index)
{
    nwkey->i_wepon = IEEE80211_NWKEY_WEP;
    nwkey->i_defkid = key_index + 1;
    nwkey->i_key[key_index].i_keylen = (int)key_len;
    nwkey->i_key[key_index].i_keydat = key;
    ieee80211_ioctl_setnwkeys(ic, nwkey);
}

static bool assocPayloadSanity(const struct apple80211_assoc_data *ad)
{
    if (ad->ad_ssid_len > APPLE80211_MAX_SSID_LEN)
        return false;
    if (ad->ad_key.key_len > APPLE80211_KEY_BUFF_LEN)
        return false;
    if (ad->ad_key.key_index >= IEEE80211_WEP_NKID)
        return false;
    if (size_t(ad->ad_rsn_ie[1]) + 2 > APPLE80211_MAX_RSN_IE_LEN)
        return false;
    return true;
}

static bool cipherPayloadSanity(const struct apple80211_key *key)
{
    if (key->key_len > APPLE80211_KEY_BUFF_LEN)
        return false;
    if (key->key_rsc_len > APPLE80211_RSC_LEN)
        return false;
    if (key->key_index >= IEEE80211_WEP_NKID)
        return false;
    return true;
}

static IOReturn addPmksaEntry(struct ieee80211com *ic, const struct apple80211_key *key)
{
    if (!ic->ic_bss || key->key_len < 32)
        return kIOReturnBadArgument;
    ieee80211_pmksa_add(ic, IEEE80211_AKM_8021X, ic->ic_bss->ni_macaddr, key->key, 0);
    return kIOReturnSuccess;
}

static int vhtRateIndex(const struct ieee80211_node *ni, int sgi, int nss)
{
    const struct
    {
        uint8_t width;
        int offset;
    } kBwOffset[] = {{IEEE80211_CHAN_WIDTH_40, 4},
                     {IEEE80211_CHAN_WIDTH_80, 8},
                     {IEEE80211_CHAN_WIDTH_80P80, 12},
                     {IEEE80211_CHAN_WIDTH_160, 12}};
    int index = sgi ? 1 : 0;
    for (size_t k = 0; k < sizeof(kBwOffset) / sizeof(kBwOffset[0]); ++k)
    {
        if (kBwOffset[k].width == ni->ni_chw)
            index += kBwOffset[k].offset;
    }
    index += 2 * (nss - 1);
    return index;
}

static int htRateIndex(const struct ieee80211_node *ni, int sgi)
{
    int index = sgi ? 1 : 0;
    if (ni->ni_chw == IEEE80211_CHAN_WIDTH_40)
        index += (IEEE80211_HT_RATESET_MIMO4_SGI + 1);
    index += ni->ni_txmcs / 16;
    const int nss = ni->ni_txmcs / 8 + 1;
    index += 2 * (nss - 1);
    return index;
}

static uint8_t vhtBwFromChanWidth(u_int8_t chw)
{
    const struct
    {
        u_int8_t key;
        uint8_t bw;
    } kBw[] = {{IEEE80211_CHAN_WIDTH_40, 40},
               {IEEE80211_CHAN_WIDTH_80, 80},
               {IEEE80211_CHAN_WIDTH_80P80, 160},
               {IEEE80211_CHAN_WIDTH_160, 160}};
    for (size_t k = 0; k < sizeof(kBw) / sizeof(kBw[0]); ++k)
    {
        if (kBw[k].key == chw)
            return kBw[k].bw;
    }
    return 20;
}

static bool gtkKeyChanged(const struct ieee80211_key *k, int keylen, const u_int8_t *gtk)
{
    if (k->k_cipher == IEEE80211_CIPHER_NONE)
        return true;
    if (k->k_len != (u_int)keylen)
        return true;
    return memcmp(k->k_key, gtk, keylen) != 0;
}

static void fillGroupKey(struct ieee80211_key *k, u_int8_t kid,
                         const struct ieee80211_node *ni, const u_int8_t *gtk, int keylen,
                         const u_int8_t *rsc)
{
    memset(k, 0, sizeof(*k));
    k->k_id = kid;
    k->k_cipher = ni->ni_rsngroupcipher;
    k->k_flags = IEEE80211_KEY_GROUP;
    k->k_rsc[0] = LE_READ_6(rsc);
    k->k_len = keylen;
    memcpy(k->k_key, gtk, k->k_len);
}

static void fillPairwiseKey(struct ieee80211_key *k, const struct ieee80211_node *ni,
                            const u_int8_t *key, int keylen)
{
    memset(k, 0, sizeof(*k));
    k->k_cipher = ni->ni_rsncipher;
    k->k_rsc[0] = 0;
    k->k_len = keylen;
    memcpy(k->k_key, key, k->k_len);
}

static void publishNumber(IOService *service, const char *key, UInt64 value)
{
    OSNumber *number = OSNumber::withNumber(value, 64);
    if (number != nullptr)
    {
        ITL_DIAG(service->setProperty(key, number));
        number->release();
    }
}

IOReturn AirportItlwmSkywalkInterface::associateSSID(uint8_t *ssid, uint32_t ssid_len,
                                                     const struct ether_addr &bssid,
                                                     uint32_t authtype_lower,
                                                     uint32_t authtype_upper, uint8_t *key,
                                                     uint32_t key_len, int key_index)
{
    struct ieee80211com *ic = fHalService->get80211Controller();
    static_assert(sizeof(ic->ic_psk) == 32, "PMK size");
    if (ic == nullptr)
        return kIOReturnBadArgument;
    if (!associateRequestValid(ssid, ssid_len, authtype_lower, authtype_upper, key, key_len,
                               key_index))
        return kIOReturnBadArgument;

    resetJoinState(ic);

    struct ieee80211_wpaparams wpa;
    struct ieee80211_nwkey nwkey;
    bzero(&wpa, sizeof(wpa));
    bzero(&nwkey, sizeof(nwkey));

    copyJoinSsid(ic, ssid, ssid_len);
    applyJoinBssid(ic, bssid);

    const uint32_t requestedUpper = authtype_upper;
    authtype_upper = effectiveAuthUpper(authtype_upper);
    const bool morphed = authtype_upper != requestedUpper;

    if (morphed)
        wpa.i_protos |= IEEE80211_WPA_PROTO_WPA2;
    if (joinInWpaFamily(authtype_upper))
    {
        XYLog("%s %d\n", __FUNCTION__, __LINE__);
        wpa.i_protos = IEEE80211_WPA_PROTO_WPA1 | IEEE80211_WPA_PROTO_WPA2;
    }

    if (joinInPskFamily(authtype_upper))
    {
        XYLog("%s %d\n", __FUNCTION__, __LINE__);
        // associateRequestValid checked that the key is exactly the 32-byte PMK (audit P-R04).
        stageJoinPsk(ic, &wpa, key);
    }
    if (joinInEnterpriseFamily(authtype_upper))
    {
        XYLog("%s %d\n", __FUNCTION__, __LINE__);
        stageJoinEnterprise(ic, &wpa);
    }

    const bool openJoin = authtype_upper == APPLE80211_AUTHTYPE_NONE &&
                          authtype_lower == APPLE80211_AUTHTYPE_OPEN;
    if (openJoin && key_len > 0)
    { // Open or WEP Open System
        XYLog("%s %d\n", __FUNCTION__, __LINE__);
        stageJoinWep(ic, &nwkey, key, key_len, key_index);
    }
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getAUTH_TYPE(struct apple80211_authtype_data *ad)
{
    if (ad == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    ad->version = APPLE80211_VERSION;
    ad->authtype_lower = current_authtype_lower;
    ad->authtype_upper = current_authtype_upper;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getCHANNEL(struct apple80211_channel_data *cd)
{
    if (cd == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_state != IEEE80211_S_RUN)
        return 6;
    const struct ieee80211_node *ni = ic->ic_bss;
    memset(cd, 0, sizeof(apple80211_channel_data));
    cd->version = APPLE80211_VERSION;
    cd->channel.version = APPLE80211_VERSION;
    cd->channel.channel = ieee80211_chan2ieee(ic, ni->ni_chan);
    cd->channel.flags = ieeeChanFlag2apple(ni->ni_chan->ic_flags, ni->ni_chw);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getMCS_INDEX_SET(struct apple80211_mcs_index_set_data *ad)
{
    if (ad == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_state != IEEE80211_S_RUN)
        return 6;
    memset(ad, 0, sizeof(*ad));
    ad->version = APPLE80211_VERSION;
    const size_t size = min(ARRAY_SIZE(ic->ic_bss->ni_rxmcs), ARRAY_SIZE(ad->mcs_set_map));
    const uint8_t *src = ic->ic_bss->ni_rxmcs;
    uint8_t *dst = ad->mcs_set_map;
    for (size_t i = 0; i < size; ++i)
        dst[i] = src[i];
    return kIOReturnSuccess;
}

static uint32_t activePhyMode(const struct ieee80211com *ic)
{
    if (ic->ic_curmode == IEEE80211_MODE_11AX)
    {
        if (ic->ic_state == IEEE80211_S_RUN && ic->ic_bss &&
            (ic->ic_bss->ni_flags & IEEE80211_NODE_HE))
            return APPLE80211_MODE_11AX;
        return APPLE80211_MODE_AUTO;
    }
    const struct
    {
        u_int16_t src;
        uint32_t dst;
    } kModeMap[] = {
        {IEEE80211_MODE_AUTO, APPLE80211_MODE_AUTO},
        {IEEE80211_MODE_11A, APPLE80211_MODE_11A},
        {IEEE80211_MODE_11B, APPLE80211_MODE_11B},
        {IEEE80211_MODE_11G, APPLE80211_MODE_11G},
        {IEEE80211_MODE_11N, APPLE80211_MODE_11N},
        {IEEE80211_MODE_11AC, APPLE80211_MODE_11AC},
    };
    for (size_t k = 0; k < sizeof(kModeMap) / sizeof(kModeMap[0]); ++k)
    {
        if (kModeMap[k].src == ic->ic_curmode)
            return kModeMap[k].dst;
    }
    return APPLE80211_MODE_AUTO;
}

IOReturn AirportItlwmSkywalkInterface::getPHY_MODE(struct apple80211_phymode_data *pd)
{
    if (pd == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();

    uint32_t cap = APPLE80211_MODE_11A | APPLE80211_MODE_11B | APPLE80211_MODE_11G |
                   APPLE80211_MODE_11N;
    if (ic->ic_flags & IEEE80211_F_VHTON)
        cap |= APPLE80211_MODE_11AC;
    if (ic->ic_flags & IEEE80211_F_HEON)
        cap |= APPLE80211_MODE_11AX;
    pd->version = APPLE80211_VERSION;
    pd->phy_mode = cap;
    pd->active_phy_mode = activePhyMode(ic);

    return kIOReturnSuccess;
}

// ifnet_t AirportItlwmSkywalkInterface::
// getBSDInterface()
//{
//     if (instance->bsdInterface)
//         return instance->bsdInterface->getIfnet();
//     return NULL;
// }

IOReturn AirportItlwmSkywalkInterface::getSSID(struct apple80211_ssid_data *sd)
{
    if (sd == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_state != IEEE80211_S_RUN)
        return 6;
    memset(sd, 0, sizeof(*sd));
    sd->version = APPLE80211_VERSION;
#ifdef AIRPORT_WCL
    sd->ssid_len = MIN(ic->ic_bss->ni_esslen, sizeof(sd->ssid_bytes));
    memcpy(sd->ssid_bytes, ic->ic_bss->ni_essid, sd->ssid_len);
#else
    // ic_des_essid is a 32-byte field with no terminator: a 32-byte SSID made strlen run into
    // the next fields (audit P-S01). Use the stored length, bounded by both buffers.
    sd->ssid_len =
        (uint32_t)SkyCopy::copyCounted(sd->ssid_bytes, sizeof(sd->ssid_bytes), ic->ic_des_essid,
                                       sizeof(ic->ic_des_essid), ic->ic_des_esslen);
#endif
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getSTATE(struct apple80211_state_data *sd)
{
    if (sd == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    memset(sd, 0, sizeof(*sd));
    sd->version = APPLE80211_VERSION;
    sd->state = fHalService->get80211Controller()->ic_state;
    return kIOReturnSuccess;
}

bool AirportItlwmSkywalkInterface::init(IOService *provider)
{
    bool ret = IO80211InfraInterface::init();
    if (ret == false)
    {
        XYLog("%s IO80211InfraInterface init failed\n", __PRETTY_FUNCTION__);
        return false;
    }
    instance = OSDynamicCast(AirportItlwm, provider);
    if (instance == nullptr)
        return false;
    this->fHalService = instance->fHalService;
    this->scanSource = instance->scanSource;
#ifdef AIRPORT_WCL
    IOEthernetAddress address;
    if (instance->getHardwareAddress(&address) != kIOReturnSuccess)
        return false;
    memcpy(wclPermanentMAC, &address, sizeof(wclPermanentMAC));
    if (!IO80211SkywalkInterface::init(provider, reinterpret_cast<ether_addr *>(&address)))
        return false;
    if (!initWCL())
        return false;
#endif
    ITL_DIAG_ONLY(itlProbeGateVtable("init");)
    return ret;
}

IOReturn AirportItlwmSkywalkInterface::setAUTH_TYPE(struct apple80211_authtype_data *ad)
{
    if (ad == nullptr)
        return kIOReturnBadArgument;
    current_authtype_lower = ad->authtype_lower;
    current_authtype_upper = ad->authtype_upper;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setCIPHER_KEY(struct apple80211_key *key)
{
#ifdef AIRPORT_WCL
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(8), key);
#else
    // Used on Sonoma, which has no WCL. Never log key material, and check every caller length and
    // index before it is used (security audit L02).
    if (key == nullptr || !cipherPayloadSanity(key))
        return kIOReturnBadArgument;
    XYLog("%s: len=%u cipher_type=%u flags=%u index=%u rsc_len=%u\n", __FUNCTION__, key->key_len,
          key->key_cipher_type, key->key_flags, key->key_index, key->key_rsc_len);
    static_assert(__offsetof(struct apple80211_key, key_ea) == 92, "struct corrupted");
    static_assert(__offsetof(struct apple80211_key, key_rsc_len) == 80, "struct corrupted");
    static_assert(__offsetof(struct apple80211_key, wowl_kck_len) == 100, "struct corrupted");
    static_assert(__offsetof(struct apple80211_key, wowl_kek_len) == 120, "struct corrupted");
    static_assert(__offsetof(struct apple80211_key, wowl_kck_key) == 104, "struct corrupted");

    struct ieee80211com *ic = fHalService->get80211Controller();
    switch (key->key_cipher_type)
    {
    case APPLE80211_CIPHER_NONE:
        break;
    case APPLE80211_CIPHER_WEP_40:
    case APPLE80211_CIPHER_WEP_104:
        XYLog("Setting WEP key %d is not supported\n", key->key_index);
        break;
    case APPLE80211_CIPHER_TKIP:
    case APPLE80211_CIPHER_AES_OCB:
    case APPLE80211_CIPHER_AES_CCM:
        // setPTK and setGTK use the current BSS node.
        if (ic->ic_bss == nullptr)
            return kIOReturnNotReady;
        if (key->key_flags == 4)
            setPTK(key->key, key->key_len);
        else if (key->key_flags == 0)
            setGTK(key->key, key->key_len, key->key_index, key->key_rsc);
        break;
    case APPLE80211_CIPHER_PMK:
        XYLog("Setting WPA PMK is not supported\n");
        break;
    case APPLE80211_CIPHER_MSK:
    {
        XYLog("Setting MSK\n");
        IOReturn pmksaResult = addPmksaEntry(ic, key);
        if (pmksaResult != kIOReturnSuccess)
            return pmksaResult;
        break;
    }
    case APPLE80211_CIPHER_PMKSA:
    {
        XYLog("Setting WPA PMKSA\n");
        IOReturn pmksaResult = addPmksaEntry(ic, key);
        if (pmksaResult != kIOReturnSuccess)
            return pmksaResult;
        break;
    }
    }
    // fInterface->postMessage(APPLE80211_M_CIPHER_KEY_CHANGED);
    return kIOReturnSuccess;
#endif
}

void AirportItlwmSkywalkInterface::setGTK(const u_int8_t *gtk, size_t key_len, u_int8_t kid,
                                          u_int8_t *rsc)
{
    struct ieee80211com *ic = fHalService->get80211Controller();
    struct ieee80211_node *ni = ic->ic_bss;

    if (gtk != nullptr)
    {
        const int keylen = ieee80211_cipher_keylen(ni->ni_rsngroupcipher);
        if (keylen < 0 || key_len != (size_t)keylen)
        {
            XYLog("GTK length mismatch. expected %d, got %zu\n", keylen, key_len);
            return;
        }
        struct ieee80211_key *k = &ic->ic_nw_keys[kid];
        if (gtkKeyChanged(k, keylen, gtk))
        {
            fillGroupKey(k, kid, ni, gtk, keylen, rsc);
            /* install the GTK */
            if ((*ic->ic_set_key)(ic, ni, k) != 0)
            {
                XYLog("setting GTK failed\n");
                return;
            }
            XYLog("setting GTK successfully\n");
        }
    }

    ni->ni_flags |= IEEE80211_NODE_TXRXPROT;
    bool openPort;
#ifndef IEEE80211_STA_ONLY
    openPort = ic->ic_opmode != IEEE80211_M_IBSS || ++ni->ni_key_count == 2;
#else
    openPort = true;
#endif
    if (openPort)
    {
        XYLog("marking port ..:%02x:%02x valid\n", ni->ni_macaddr[4], ni->ni_macaddr[5]);
        ni->ni_port_valid = 1;
        ieee80211_set_link_state(ic, LINK_STATE_UP);
        ni->ni_assoc_fail = 0;
        if (ic->ic_opmode == IEEE80211_M_STA)
            ic->ic_rsngroupcipher = ni->ni_rsngroupcipher;
    }
}

void AirportItlwmSkywalkInterface::setPTK(const u_int8_t *key, size_t key_len)
{
    struct ieee80211com *ic = fHalService->get80211Controller();
    struct ieee80211_node *ni = ic->ic_bss;

    ni->ni_rsn_supp_state = RNSA_SUPP_PTKDONE;

    if (ni->ni_rsncipher != IEEE80211_CIPHER_USEGROUP)
    {
        const int keylen = ieee80211_cipher_keylen(ni->ni_rsncipher);
        if (keylen < 0 || key_len != (size_t)keylen)
        {
            XYLog("PTK length mismatch. expected %d, got %zu\n", keylen, key_len);
            return;
        }

        /* map PTK to 802.11 key */
        struct ieee80211_key *k = &ni->ni_pairwise_key;
        fillPairwiseKey(k, ni, key, keylen);
        /* install the PTK */
        if ((*ic->ic_set_key)(ic, ni, k) != 0)
        {
            XYLog("setting PTK failed\n");
            return;
        }
        XYLog("setting PTK successfully\n");
        ni->ni_flags &= ~IEEE80211_NODE_RSN_NEW_PTK;
        ni->ni_flags &= ~IEEE80211_NODE_TXRXPROT;
        ni->ni_flags |= IEEE80211_NODE_RXPROT;
    }
    else if (ni->ni_rsncipher != IEEE80211_CIPHER_USEGROUP)
        XYLog("%s: unexpected pairwise key update received from ..:%02x:%02x\n", ic->ic_if.if_xname,
              ni->ni_macaddr[4], ni->ni_macaddr[5]);
}

IOReturn AirportItlwmSkywalkInterface::setROAM(apple80211_sta_roam_data *data)
{
    struct ieee80211com *ic = fHalService != nullptr ? fHalService->get80211Controller() : nullptr;
    if (data == nullptr || ic == nullptr)
        return kIOReturnBadArgument;

    bool targetSet = false;
    for (int i = 0; i < IEEE80211_ADDR_LEN; i++)
        targetSet |= data->target_bssid[i] != 0;

    XYLog("%s rcc_channels=%d unk=%d target_channel=%d target_bssid=%s%s\n",
          __FUNCTION__, data->rcc_channels, data->unk1, data->taget_channel,
          ether_sprintf(data->target_bssid), targetSet ? " (directed)" : " (any)");

    if (ic->ic_bss == nullptr)
        return kIOReturnNotReady;

    if (targetSet && memcmp(data->target_bssid, ic->ic_bss->ni_macaddr,
                            IEEE80211_ADDR_LEN) == 0)
        return kIOReturnSuccess;   // already on the requested BSS

    // Keep the current association credentials; Apple's directed-roam request
    // only carries the target BSSID/channel.
    if (ic->ic_des_esslen == 0 && ic->ic_bss->ni_esslen != 0)
    {
        memcpy(ic->ic_des_essid, ic->ic_bss->ni_essid, ic->ic_bss->ni_esslen);
        ic->ic_des_esslen = ic->ic_bss->ni_esslen;
    }

    if (targetSet)
    {
        memcpy(ic->ic_des_bssid, data->target_bssid, IEEE80211_ADDR_LEN);
        ic->ic_flags |= IEEE80211_F_DESBSSID;
    }
    else
    {
        bzero(ic->ic_des_bssid, IEEE80211_ADDR_LEN);
        ic->ic_flags &= ~IEEE80211_F_DESBSSID;
    }

    if (ic->ic_state == IEEE80211_S_RUN)
    {
        ic->ic_assoc_status = APPLE80211_STATUS_UNAVAILABLE;
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
    }

    ITL_DIAG(setProperty("AWDLLastRoamRequest", targetSet ? "directed" : "any"));
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setVIRTUAL_IF_CREATE(apple80211_virt_if_create_data *data)
{
    if (instance == nullptr)
        return kIOReturnNotReady;

    publishNumber(instance, "AWDLCreateRequests",
                  __sync_add_and_fetch(&instance->awdlCreateRequests, 1));
    if (data == nullptr)
    {
        publishNumber(instance, "AWDLCreateResult", kIOReturnBadArgument);
        return kIOReturnBadArgument;
    }

    publishNumber(instance, "AWDLCreateRole", data->role);
    if (!instance->awdlInterfaceTest || data->role != APPLE80211_VIF_AWDL)
    {
        publishNumber(instance, "AWDLCreateResult", kIOReturnUnsupported);
        return kIOReturnUnsupported;
    }
    if (instance->fAWDLInterface != nullptr)
    {
        publishNumber(instance, "AWDLCreateResult", kIOReturnSuccess);
        return kIOReturnSuccess;
    }

    ether_addr address;
    memcpy(address.octet, data->mac, sizeof(address.octet));
    const bool attached = instance->attachVirtualInterface(&instance->fAWDLInterface, &address,
                                                           data->role, false);
    IOReturn result = attached ? kIOReturnSuccess : kIOReturnError;
#if defined(AWDL_NATIVE)
    if (attached)
    {
        result = static_cast<AWDLInterface *>(instance->fAWDLInterface)
                     ->initializeNetwork(instance, instance->getWorkQueue(), address);
        if (result != kIOReturnSuccess)
        {
            // initializeNetwork unwinds an unpublished object. Native virtual
            // terminate() assumes a started controller context, which a failed
            // start does not guarantee; detach this unpublished service directly.
            instance->fAWDLInterface->detach(instance);
            instance->fAWDLInterface->release();
            instance->fAWDLInterface = nullptr;
        }
    }
#endif
    publishNumber(instance, "AWDLCreateResult", result);
    return result;
}

extern bool buildAllowed();
extern bool featureEnabled(const char *name);
extern int noteCardStreams(const struct ieee80211com *ic);
// -itlawdlcaps: answer the native stack's HT and VHT capability requests. Without them it
// assumes one HT stream and no VHT, and advertises that to AWDL peers in TLV 7 and leaves out
// TLV 17, so a peer sends to us at 20 MHz on one stream. The values are the AX211's own.
static bool advertiseCaps()
{
    static int cached = -1;
    if (cached < 0)
    {
        cached = buildAllowed() && featureEnabled("-itlawdlcaps") ? 1 : 0;
    }
    return cached == 1;
}

IOReturn AirportItlwmSkywalkInterface::getHT_CAPABILITY(struct apple80211_ht_capability *data)
{
    if (data == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    if (!advertiseCaps())
        return kIOReturnUnsupported;
    memset(data, 0, sizeof(*data));
    data->version = APPLE80211_VERSION;
    data->hc_id = IEEE80211_ELEMID_HTCAPS;
    data->hc_len = 26;
    // LDPC, 20/40 MHz, SM power save off, short GI at 20 and 40 MHz: 0x006f, as the stack's
    // default.
    data->hc_cap = 0x006f;
    // Maximum A-MPDU 64 KB, minimum spacing 8 us.
    data->hc_param = 0x1b;
    // MCS 0 to 15 (two spatial streams), or 0 to 7 on a card with one (#87).
    data->hc_mcsset[0] = 0xff;
    const int streams = noteCardStreams(fHalService->get80211Controller());
    data->hc_mcsset[1] = streams == 1 ? 0x00 : 0xff;
    return kIOReturnSuccess;
}

// -itlawdlcapshtonly: two HT streams, but no VHT, to see what VHT changes on its own.
static bool advertiseHighThroughputOnly()
{
    static int cached = -1;
    if (cached < 0)
    {
        int dummy = 0;
        cached = PE_parse_boot_argn("-itlawdlcapshtonly", &dummy, sizeof(dummy)) ? 1 : 0;
    }
    return cached == 1;
}

IOReturn AirportItlwmSkywalkInterface::getAP_IE_LIST(struct apple80211_ap_ie_data *data)
{
    if (data == nullptr)
        return kIOReturnError;
    struct ieee80211com *ic = fHalService->get80211Controller();
    const struct ieee80211_node *ni = ic->ic_bss;
    if (ni == NULL || ni->ni_rsnie_tlv == NULL || ni->ni_rsnie_tlv_len == 0 ||
        ni->ni_rsnie_tlv_len > data->len || ni->ni_rsnie_tlv_len > 1024)
        return kIOReturnError;
    data->version = APPLE80211_VERSION;
    data->len = ni->ni_rsnie_tlv_len;
    memcpy(data->ie_data, ni->ni_rsnie_tlv, data->len);
    return kIOReturnSuccess;
}

IOReturn
AirportItlwmSkywalkInterface::getASSOCIATION_STATUS(struct apple80211_assoc_status_data *hv)
{
    if (hv == nullptr)
        return kIOReturnError;
    struct ieee80211com *ic = fHalService->get80211Controller();
    memset(hv, 0, sizeof(*hv));
    hv->version = APPLE80211_VERSION;
    hv->status = (ic->ic_state == IEEE80211_S_RUN) ? APPLE80211_STATUS_SUCCESS
                                                   : APPLE80211_STATUS_UNAVAILABLE;
    //    XYLog("%s, %d\n", __FUNCTION__, hv->status);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getBSSID(struct apple80211_bssid_data *bd)
{
    if (bd == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_state != IEEE80211_S_RUN)
        return 6;
    memset(bd, 0, sizeof(*bd));
    bd->version = APPLE80211_VERSION;
    memcpy(bd->bssid.octet, ic->ic_bss->ni_bssid, APPLE80211_ADDR_LEN);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getDEAUTH(struct apple80211_deauth_data *da)
{
    if (da == nullptr)
        return kIOReturnError;
    struct ieee80211com *ic = fHalService->get80211Controller();
    da->version = APPLE80211_VERSION;
    da->deauth_reason = ic->ic_deauth_reason;
    //    XYLog("%s, %d\n", __FUNCTION__, da->deauth_reason);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getLINK_CHANGED_EVENT_DATA(
    struct apple80211_link_changed_event_data *ed)
{
    if (ed == nullptr)
        return 16;

    struct ieee80211com *ic = fHalService->get80211Controller();

    bzero(ed, sizeof(apple80211_link_changed_event_data));
    const bool linkDown = !(instance->currentStatus & kIONetworkLinkActive);
    ed->isLinkDown = linkDown;
    if (linkDown)
    {
        ed->voluntary = disassocIsVoluntary;
        ed->reason = APPLE80211_LINK_DOWN_REASON_DEAUTH;
    }
    else if (ic->ic_bss) // audit P-V03
        ed->rssi = -(0 - IWM_MIN_DBM - ic->ic_bss->ni_rssi);
    XYLog("Link %s, reason: %d, voluntary: %d\n", ed->isLinkDown ? "down" : "up", ed->reason,
          ed->voluntary);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getLOCALE(struct apple80211_locale_data *ld)
{
    if (ld == nullptr)
        return kIOReturnError;
    ld->version = APPLE80211_VERSION;
    ld->locale = APPLE80211_LOCALE_FCC;

    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getMCS(struct apple80211_mcs_data *md)
{
    if (md == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_state != IEEE80211_S_RUN || ic->ic_bss == NULL)
        return 6;
    md->version = APPLE80211_VERSION;
    md->index = ic->ic_bss->ni_txmcs;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getMCS_VHT(struct apple80211_mcs_vht_data *data)
{
    if (data == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_bss == NULL || ic->ic_curmode != IEEE80211_MODE_11AC)
        return kIOReturnError;
    memset(data, 0, sizeof(struct apple80211_mcs_vht_data));
    data->version = APPLE80211_VERSION;
    const bool shortGi = ieee80211_node_supports_vht_sgi80(ic->ic_bss) ||
                          ieee80211_node_supports_vht_sgi160(ic->ic_bss);
    data->guard_interval = shortGi ? APPLE80211_GI_SHORT : APPLE80211_GI_LONG;
    data->index = ic->ic_bss->ni_txmcs;
    data->nss = fHalService->getDriverInfo()->getTxNSS();
    data->bw = vhtBwFromChanWidth(ic->ic_bss->ni_chw);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getNOISE(struct apple80211_noise_data *nd)
{
    if (nd == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_state != IEEE80211_S_RUN)
        return 6;
    memset(nd, 0, sizeof(*nd));
    nd->version = APPLE80211_VERSION;
    nd->num_radios = 1;
    nd->noise[0] = nd->aggregate_noise = -fHalService->getDriverInfo()->getBSSNoise();
    nd->noise_unit = APPLE80211_UNIT_DBM;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getNSS(struct apple80211_nss_data *data)
{
    if (data == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    memset(data, 0, sizeof(*data));
    data->version = APPLE80211_VERSION;
    data->nss = fHalService->getDriverInfo()->getTxNSS();
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getOP_MODE(struct apple80211_opmode_data *od)
{
    if (od == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    od->version = APPLE80211_VERSION;
    od->op_mode = APPLE80211_M_STA;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getPOWERSAVE(struct apple80211_powersave_data *pd)
{
    if (pd == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    pd->version = APPLE80211_VERSION;
    // The link may only report itself as idle when the framework has not
    // asked for the power saving to be turned off. The level is only kept by
    // the WCL builds, the others have no power saving of their own.
#ifdef AIRPORT_WCL
    pd->powersave_level = (wclPowersaveLevel != APPLE80211_POWERSAVE_MODE_DISABLED)
                              ? APPLE80211_POWERSAVE_MODE_80211
                              : APPLE80211_POWERSAVE_MODE_DISABLED;
#else
    pd->powersave_level = APPLE80211_POWERSAVE_MODE_DISABLED;
#endif
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getRATE(struct apple80211_rate_data *rd)
{
    if (rd == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_bss == nullptr)
        return 6;
    if (ic->ic_state != IEEE80211_S_RUN)
        return 6;

    memset(rd, 0, sizeof(*rd));
    rd->version = APPLE80211_VERSION;
    rd->num_radios = 1;

    struct ieee80211_node *ni = ic->ic_bss;
    const int sgi = ieee80211_node_supports_sgi(ni);
    int rate = 0;

    if (ni->ni_flags & IEEE80211_NODE_HE)
    {
        rate = ni->ni_he_txrate_kbps / 1000;
    }
    else if (ic->ic_curmode == IEEE80211_MODE_11AC)
    {
        const int nss = fHalService->getDriverInfo()->getTxNSS();
        const int index = vhtRateIndex(ni, sgi, nss);
        const struct ieee80211_vht_rateset *rs = &ieee80211_std_ratesets_11ac[index];
        rate = rs->rates[ni->ni_txmcs % rs->nrates] / 2;
    }
    else if (ic->ic_curmode == IEEE80211_MODE_11N)
    {
        const int index = htRateIndex(ni, sgi);
        rate = ieee80211_std_ratesets_11n[index].rates[ni->ni_txmcs % 8] / 2;
    }
    else
    {
        rate = ni->ni_rates.rs_rates[ni->ni_txrate];
    }
    rd->rate[0] = rate;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getRATE_SET(struct apple80211_rate_set_data *ad)
{
    if (ad == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_state != IEEE80211_S_RUN)
        return 6;
    memset(ad, 0, sizeof(*ad));
    ad->version = APPLE80211_VERSION;
    const size_t size = min(ic->ic_bss->ni_rates.rs_nrates, ARRAY_SIZE(ad->rates));
    ad->num_rates = (uint32_t)size;
    for (size_t i = 0; i < size; i++)
    {
        // A reference in every build: the non-WCL copy dropped the values (audit ST01).
        struct apple80211_rate &apple_rate = ad->rates[i];
        apple_rate.version = APPLE80211_VERSION;
        apple_rate.rate = ic->ic_bss->ni_rates.rs_rates[i];
        apple_rate.flags = 0;
    }
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getRSN_IE(struct apple80211_rsn_ie_data *data)
{
    if (data == nullptr) // audit P-V03
        return kIOReturnBadArgument;
#ifdef AIRPORT_WCL
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(10), data);
#elif defined(USE_APPLE_SUPPLICANT)
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_bss == NULL || ic->ic_bss->ni_rsnie == NULL)
        return kIOReturnError;
    data->version = APPLE80211_VERSION;
    const uint8_t *src;
    uint16_t len;
    if (ic->ic_rsn_ie_override[1] > 0)
    {
        src = ic->ic_rsn_ie_override;
        len = 2 + ic->ic_rsn_ie_override[1];
    }
    else
    {
        src = ic->ic_bss->ni_rsnie;
        len = 2 + ic->ic_bss->ni_rsnie[1];
    }
    data->len = len;
    memcpy(data->ie, src, data->len);
    return kIOReturnSuccess;
#else
    return kIOReturnUnsupported;
#endif
}

IOReturn AirportItlwmSkywalkInterface::getRSSI(struct apple80211_rssi_data *rd)
{
    if (rd == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_state != IEEE80211_S_RUN)
        return 6;
    memset(rd, 0, sizeof(*rd));
    rd->num_radios = 1;
    rd->rssi_unit = APPLE80211_UNIT_DBM;
    const int value = -(0 - IWM_MIN_DBM - ic->ic_bss->ni_rssi);
    rd->rssi[0] = rd->aggregate_rssi = rd->rssi_ext[0] = rd->aggregate_rssi_ext = value;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getSUPPORTED_CHANNELS(struct apple80211_sup_channel_data *ad)
{
    if (ad == nullptr)
        return kIOReturnError;
    struct ieee80211com *ic = fHalService->get80211Controller();
    ad->version = APPLE80211_VERSION;
    ad->num_channels = 0;
    // Never past the reply's array (audit P-V03).
    for (int i = 0; i < IEEE80211_CHAN_MAX && ad->num_channels < APPLE80211_MAX_CHANNELS; i++)
    {
        if (ic->ic_channels[i].ic_freq == 0)
            continue;
        struct apple80211_channel &slot = ad->supported_channels[ad->num_channels];
        slot.channel = ieee80211_chan2ieee(ic, &ic->ic_channels[i]);
        slot.flags = ieeeChanFlag2appleScanFlagVentura(ic->ic_channels[i].ic_flags);
        ad->num_channels++;
    }
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getTXPOWER(struct apple80211_txpower_data *txd)
{
    if (txd == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_state != IEEE80211_S_RUN)
        return 6;
    memset(txd, 0, sizeof(*txd));
    txd->version = APPLE80211_VERSION;
    txd->txpower = ic->ic_txpower;
    txd->txpower_unit = APPLE80211_UNIT_PERCENT;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getVHT_CAPABILITY(struct apple80211_vht_capability *data)
{
    if (data == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    if (!advertiseCaps() || advertiseHighThroughputOnly())
        return kIOReturnUnsupported;
    memset(data, 0, sizeof(*data));
    data->version = APPLE80211_VERSION;
    // The stack copies the 14 bytes after the version: a VHT Capabilities element.
    uint8_t *element = reinterpret_cast<uint8_t *>(data) + 4;
    element[0] = 191; // Element ID.
    element[1] = 12;  // Length.
    // Max MPDU 3895, 80 MHz only, RX LDPC, short GI at 80 MHz, max A-MPDU exponent 7.
    const uint32_t info = 0x00000010U | 0x00000020U | (7U << 23);
    element[2] = uint8_t(info);
    element[3] = uint8_t(info >> 8);
    element[4] = uint8_t(info >> 16);
    element[5] = uint8_t(info >> 24);
    // MCS 0 to 9 on streams 1 and 2 (stream 1 only on a one-stream card, #87), none on the others,
    // for receive and transmit.
    const uint8_t streams =
        noteCardStreams(fHalService->get80211Controller()) == 1 ? 0xfe : 0xfa;
    element[6] = streams;
    element[7] = 0xff;
    element[10] = streams;
    element[11] = 0xff;
    return kIOReturnSuccess;
}

IOReturn
AirportItlwmSkywalkInterface::getVHT_MCS_INDEX_SET(struct apple80211_vht_mcs_index_set_data *data)
{
    if (data == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_bss == NULL || ic->ic_curmode != IEEE80211_MODE_11AC)
        return kIOReturnError;
    memset(data, 0, sizeof(struct apple80211_vht_mcs_index_set_data));
    data->version = APPLE80211_VERSION;
    data->mcs_map = ic->ic_bss->ni_vht_mcsinfo.tx_mcs_map;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setASSOCIATE(struct apple80211_assoc_data *ad)
{
    // Joins normally come through setWCL_ASSOCIATE, whose decoder bounds every length. This legacy
    // entry point used to read and copy caller lengths unchecked; check them before anything else.
    if (ad == nullptr || !assocPayloadSanity(ad))
        return kIOReturnBadArgument;
    // The SSID's length only, not its name: -itllog publishes this log in the registry (audit
    // HL02).
    XYLog("%s ssid_len=%d mode=%d ad_auth_lower=%d ad_auth_upper=%d rsn_ie_len=%d%s%s%s%s%s%s%s\n",
          __FUNCTION__, int(ad->ad_ssid_len), ad->ad_mode, ad->ad_auth_lower, ad->ad_auth_upper,
          ad->ad_rsn_ie_len, (ad->ad_flags & 2) ? ", Instant Hotspot" : "",
          (ad->ad_flags & 4) ? ", Auto Instant Hotspot" : "",
          (ad->ad_rsn_ie[APPLE80211_MAX_RSN_IE_LEN] & 1) ? ", don't disassociate" : "",
          (ad->ad_rsn_ie[APPLE80211_MAX_RSN_IE_LEN] & 2) ? ", don't blacklist" : "",
          (ad->ad_rsn_ie[APPLE80211_MAX_RSN_IE_LEN] & 4) ? ", closed Network" : "",
          (ad->ad_rsn_ie[APPLE80211_MAX_RSN_IE_LEN] & 8) ? ", 802.1X" : "",
          (ad->ad_rsn_ie[APPLE80211_MAX_RSN_IE_LEN] & 0x20) ? ", force BSSID" : "");

    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic == nullptr)
        return kIOReturnNotReady;

    switch (ic->ic_state)
    {
    case IEEE80211_S_ASSOC:
    case IEEE80211_S_AUTH:
        return kIOReturnSuccess;
    default:
        break;
    }
    if (ic->ic_state < IEEE80211_S_SCAN)
        return kIOReturnSuccess;

    if (ad->ad_mode == APPLE80211_AP_MODE_IBSS)
        return kIOReturnSuccess;

    // Refuse before the auth type and RSN element are changed, so a refused join leaves the
    // current settings as they were and macOS sees the error (audit F01).
    if (!associateRequestValid(ad->ad_ssid, ad->ad_ssid_len, ad->ad_auth_lower,
                               ad->ad_auth_upper, ad->ad_key.key, ad->ad_key.key_len,
                               ad->ad_key.key_index))
        return kIOReturnBadArgument;

    disassocIsVoluntary = false;
    struct apple80211_authtype_data auth_type_data;
    auth_type_data.version = APPLE80211_VERSION;
    auth_type_data.authtype_upper = ad->ad_auth_upper;
    auth_type_data.authtype_lower = ad->ad_auth_lower;
    setAUTH_TYPE(&auth_type_data);

    struct apple80211_rsn_ie_data rsn_ie_data;
    rsn_ie_data.version = APPLE80211_VERSION;
    rsn_ie_data.len = ad->ad_rsn_ie[1] + 2;
    memcpy(rsn_ie_data.ie, ad->ad_rsn_ie, rsn_ie_data.len);
    setRSN_IE(&rsn_ie_data);

    return associateSSID(ad->ad_ssid, ad->ad_ssid_len, ad->ad_bssid, ad->ad_auth_lower,
                         ad->ad_auth_upper, ad->ad_key.key, ad->ad_key.key_len,
                         ad->ad_key.key_index);
}

static void leaveCurrentEss(struct ieee80211com *ic)
{
    ieee80211_del_ess(ic, nullptr, 0, 1);
    ieee80211_deselect_ess(ic);
#ifdef USE_APPLE_SUPPLICANT
    ic->ic_rsn_ie_override[1] = 0;
#endif
    ic->ic_assoc_status = APPLE80211_STATUS_UNAVAILABLE;
    ic->ic_deauth_reason = APPLE80211_REASON_ASSOC_LEAVING;
    ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
}

IOReturn AirportItlwmSkywalkInterface::setDEAUTH(struct apple80211_deauth_data *da)
{
    XYLog("%s\n", __FUNCTION__);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setDISASSOCIATE(struct apple80211_disassoc_data *ad)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = fHalService->get80211Controller();

    if (ic->ic_state < IEEE80211_S_SCAN)
        return kIOReturnSuccess;

    if (ic->ic_state > IEEE80211_S_AUTH && ic->ic_bss != NULL)
        IEEE80211_SEND_MGMT(ic, ic->ic_bss, IEEE80211_FC0_SUBTYPE_DEAUTH,
                            IEEE80211_REASON_AUTH_LEAVE);

    if (ic->ic_state == IEEE80211_S_ASSOC || ic->ic_state == IEEE80211_S_AUTH)
        return kIOReturnSuccess;

    disassocIsVoluntary = true;
    leaveCurrentEss(ic);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::setRSN_IE(struct apple80211_rsn_ie_data *data)
{
#ifdef AIRPORT_WCL
    return _fCommandGate->runAction(wclCommand, this, reinterpret_cast<void *>(9), data);
#elif defined(USE_APPLE_SUPPLICANT)
    if (data == nullptr)
        return kIOReturnError;
    struct ieee80211com *ic = fHalService->get80211Controller();
    static_assert(sizeof(ic->ic_rsn_ie_override) == APPLE80211_MAX_RSN_IE_LEN,
                  "Max RSN IE length mismatch");
    memcpy(ic->ic_rsn_ie_override, data->ie, APPLE80211_MAX_RSN_IE_LEN);
    if (ic->ic_state == IEEE80211_S_RUN && ic->ic_bss != nullptr)
        ieee80211_save_ie(data->ie, &ic->ic_bss->ni_rsnie);
    return kIOReturnSuccess;
#else
    return kIOReturnUnsupported;
#endif
}

IOReturn AirportItlwmSkywalkInterface::setSCANCACHE_CLEAR(void *req)
{
    XYLog("%s\n", __FUNCTION__);
    struct ieee80211com *ic = fHalService->get80211Controller();
    // if doing background or active scan, don't free nodes.
    if (ic->ic_flags & (IEEE80211_F_BGSCAN | IEEE80211_F_ASCAN))
        return kIOReturnSuccess;
    ieee80211_free_allnodes(ic, 0);
    return kIOReturnSuccess;
}

// Scan diagnostic for the station scan path (#20, #24, #45: scans end with no results).
// 0.6.0-alpha.1 put these counters in AirportSTAIOCTL.cpp, which no target builds (audit T03), so
// the Sonoma kext had none. Requests, refusals ("wrap": the last result list is still being read;
// "init": the interface isn't up), and results per list. The Sonoma kext (no WCL) publishes them as
// ItlwmScanStats, the key testers are asked for; the WCL kexts already use that key for the WCL
// path, so there they are ItlwmScanStatsSTA.
static uint32_t staScanRequests, staScanWrap, staScanInit, staScanAccepted, staScanLists,
    staScanEmptyLists, staScanResults, staScanLastCount, staScanCount;

static void formatScanStats(char *text, size_t cap)
{
    snprintf(text, cap,
             "req=%u ok=%u wrap=%u init=%u lists=%u empty=%u results=%u last=%u", staScanRequests,
             staScanAccepted, staScanWrap, staScanInit, staScanLists, staScanEmptyLists,
             staScanResults, staScanLastCount);
}

static void staScanPublish(IOService *service)
{
    if (service == nullptr)
        return;
    char text[160];
    formatScanStats(text, sizeof(text));
#ifdef AIRPORT_WCL
    ITL_DIAG(service->setProperty("ItlwmScanStatsSTA", text));
#else
    ITL_DIAG(service->setProperty("ItlwmScanStats", text));
#endif
}

static void armScanSource(IOTimerEventSource *source)
{
    if (source != nullptr)
    {
        source->setTimeoutMS(100);
        source->enable();
    }
}

IOReturn AirportItlwmSkywalkInterface::setSCAN_REQ(struct apple80211_scan_data *sd)
{
#if defined(AIRPORT_WCL)
    /*
     * Run it as a WCL scan directed at its SSID on its channels, then answer
     * with the legacy scan-done event Apple80211Scan waits for. The old path
     * ran an undirected background scan, so a hidden hotspot (whose SSID only
     * this request carries) was never probed.
     */
    if (!sd || fScanCursor.wrapping)
        return 22;
    return beginLegacyScan(sd);
#else
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (sd == nullptr)
        return kIOReturnBadArgument;
    if (ic == nullptr)
        return kIOReturnNotReady;
    ++staScanRequests;
    if (fScanCursor.wrapping)
    {
        ++staScanWrap;
        staScanPublish(instance);
        return 22;
    }
    if (ic->ic_state <= IEEE80211_S_INIT)
    {
        ++staScanInit;
        staScanPublish(instance);
        return 22;
    }
    ++staScanAccepted;
    staScanPublish(instance);
    if (sd->scan_type == APPLE80211_SCAN_TYPE_FAST || sd->scan_type == APPLE80211_SCAN_TYPE_PASSIVE)
    {
        armScanSource(scanSource);
        return kIOReturnSuccess;
    }
    ieee80211_begin_cache_bgscan(&ic->ic_ac.ac_if);
    armScanSource(scanSource);
    return kIOReturnSuccess;
#endif
}

extern OSDictionary *convertScanToDictionary(apple80211_scan_result *a1);

static void fillNodeIe(apple80211_scan_result *result, const struct ieee80211_node *node)
{
    if (node->ni_rsnie_tlv != nullptr && node->ni_rsnie_tlv_len > 0)
    {
        size_t ielen = MIN((size_t)node->ni_rsnie_tlv_len, sizeof(result->asr_ie_data));
        result->asr_ie_len = (int16_t)ielen;
        memcpy(result->asr_ie_data, node->ni_rsnie_tlv, ielen);
    }
    else
    {
        result->asr_ie_len = 0;
    }
}

static void fillNodeChannel(apple80211_scan_result *result, ItlHalService *hal,
                            const struct ieee80211_node *node)
{
    result->asr_channel.version = APPLE80211_VERSION;
    result->asr_channel.channel = ieee80211_chan2ieee(hal->get80211Controller(), node->ni_chan);
    result->asr_channel.flags = ieeeChanFlag2appleScanFlagVentura(node->ni_chan->ic_flags);
}

static int scanRssiFromNode(const struct ieee80211_node *node)
{
    return -(0 - IWM_MIN_DBM - node->ni_rssi);
}

static void copyNodeSsid(apple80211_scan_result *result, const struct ieee80211_node *node)
{
    result->asr_ssid_len = node->ni_esslen;
    if (result->asr_ssid_len != 0)
        memcpy(&result->asr_ssid, node->ni_essid, result->asr_ssid_len);
}

static void recordEmptyScanList(bool newList)
{
    ++staScanLists;
    if (newList)
    {
        ++staScanEmptyLists;
        staScanLastCount = staScanCount = 0;
    }
    else
    {
        staScanLastCount = staScanCount;
        staScanCount = 0;
    }
}

static int32_t lqmFromRssi(int rssi)
{
    if (rssi >= -70)
        return 100;
    if (rssi >= -80)
        return 50;
    return 10;
}

static int convertNodeToScanResult(ItlHalService *fHalService,
                                   struct ieee80211_node *fNextNodeToSend,
                                   apple80211_scan_result *result)
{
    bzero(result, sizeof(*result));
    result->version = APPLE80211_VERSION;
    fillNodeIe(result, fNextNodeToSend);
    result->asr_beacon_int = fNextNodeToSend->ni_intval;
    // The count first, bounded by both arrays; the loop ran zero times before (audit ST06).
    result->asr_nrates = (uint8_t)SkyCopy::copyCounted(
        result->asr_rates, APPLE80211_MAX_RATES, fNextNodeToSend->ni_rates.rs_rates,
        IEEE80211_RATE_MAXSIZE, fNextNodeToSend->ni_rates.rs_nrates);
    result->asr_age = (uint32_t)(airport_up_time() - fNextNodeToSend->ni_age_ts);
    result->asr_cap = fNextNodeToSend->ni_capinfo;
    fillNodeChannel(result, fHalService, fNextNodeToSend);
    result->asr_noise = -fHalService->getDriverInfo()->getBSSNoise();
    result->asr_rssi = scanRssiFromNode(fNextNodeToSend);
    memcpy(result->asr_bssid, fNextNodeToSend->ni_bssid, IEEE80211_ADDR_LEN);
    copyNodeSsid(result, fNextNodeToSend);
    return 0;
}

IOReturn AirportItlwmSkywalkInterface::getCURRENT_NETWORK(apple80211_scan_result *sr)
{
    if (sr == nullptr) // audit P-V03
        return kIOReturnBadArgument;
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (ic->ic_state != IEEE80211_S_RUN || ic->ic_bss == NULL)
        return kIOReturnError;
    convertNodeToScanResult(fHalService, ic->ic_bss, sr);
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getCOLOCATED_NETWORK_SCOPE_ID(
    apple80211_colocated_network_scope_id *as)
{
    if (as == nullptr)
        return kIOReturnBadArgument;
    as->version = APPLE80211_VERSION;
    return kIOReturnSuccess;
}

IOReturn AirportItlwmSkywalkInterface::getSCAN_RESULT(struct apple80211_scan_result *sr)
{
    if (sr == nullptr)
        return kIOReturnBadArgument;
    // The node tree can change between two requests (cache expiry, scan end, state changes free
    // nodes), so no node pointer is kept across them (audit ST02). include/SkyScanCursor.hpp,
    // tests/scan_cursor.cpp.
    struct ieee80211com *ic = fHalService->get80211Controller();
    if (!ic)
        return kIOReturnNotReady;
    const bool newList = !fScanCursor.started && !fScanCursor.wrapping;
    struct ieee80211_node *node = SkyScan::nextResult<struct ieee80211_node>(
        fScanCursor, [ic]() { return RB_MIN(ieee80211_tree, &ic->ic_tree); },
        [](struct ieee80211_node *n)
        { return RB_NEXT(ieee80211_tree, unused, n); }, // RB_NEXT needs no tree
        [](struct ieee80211_node *n) -> const uint8_t * { return n->ni_macaddr; });
    if (node == NULL)
    {
        recordEmptyScanList(newList);
        staScanPublish(instance);
        return 5;
    }
    ++staScanCount;
    ++staScanResults;
    convertNodeToScanResult(fHalService, node, sr);
    SkyScan::noteReturned(fScanCursor, node->ni_macaddr,
                          RB_NEXT(ieee80211_tree, &ic->ic_tree, node) == NULL);

    return kIOReturnSuccess;
}

#ifdef AIRPORT_WCL
IOReturn AirportItlwmSkywalkInterface::getHW_ADDR(apple80211_hw_mac_address *data)
{
    if (data == nullptr)
        return kIOReturnBadArgument;
    AirportWCL::HardwareAddress value;
    if (!AirportWCL::copyHardwareAddress(wclPermanentMAC, value))
        return kIOReturnNotReady;
    memcpy(data, &value, sizeof(value));
    return kIOReturnSuccess;
}

#if __IO80211_TARGET == __MAC_15_2
IOReturn AirportItlwmSkywalkInterface::setMacAddress(ether_addr &address)
{
    return instance->setHardwareAddress(&address, IEEE80211_ADDR_LEN);
}
#else
IOReturn AirportItlwmSkywalkInterface::setMacAddress(mloAddrArray &addresses)
{
    return instance->setHardwareAddress(&addresses, IEEE80211_ADDR_LEN);
}
#endif

#endif

#ifndef AIRPORT_WCL
IOReturn AirportItlwmSkywalkInterface::getHW_ADDR(apple80211_hw_mac_address *)
{
    return kIOReturnUnsupported;
}
#endif

#ifndef AIRPORT_WCL
// Sonoma has no WCL, but the same metric matters: without it en0's link quality stays "off" (-2),
// apsd won't connect push over Wi-Fi, and iMessage fails (upstream's Sonoma release notes say as
// much). IOSkywalkNetworkInterface::reportLinkQuality is exported by 23J631's IOSkywalkFamily.
extern "C" IOReturn itlReportLinkQualitySonoma(IOSkywalkNetworkInterface *, unsigned int) __asm__(
    "__ZN25IOSkywalkNetworkInterface17reportLinkQualityEj");

void AirportItlwmSkywalkInterface::postLinkQuality()
{
    struct ieee80211com *ic = fHalService ? fHalService->get80211Controller() : nullptr;
    if (!ic)
        return;
    // The kernel's IFNET_LQM_THRESH_* values: off -2, bad 10, poor 50, good 100.
    const bool up = ic->ic_state == IEEE80211_S_RUN && ic->ic_bss && ic->ic_bss->ni_port_valid;
    int32_t quality = -2;
    if (up)
    {
        if (++linkQualityTicks % 2)
            return;
        apple80211_rssi_data rssi = {};
        if (getRSSI(&rssi) != kIOReturnSuccess || rssi.aggregate_rssi >= 0)
            return;
        quality = lqmFromRssi(rssi.aggregate_rssi);
        if (quality == linkQualityReported)
            return;
    }
    else if (!linkQualityReported)
    {
        return; // already off, or never reported
    }
    const IOReturn result = itlReportLinkQualitySonoma(
        static_cast<IOSkywalkNetworkInterface *>(this), uint32_t(quality));
    if (result == kIOReturnSuccess)
        linkQualityReported = up ? quality : 0;
    ITL_DIAG(setProperty("ItlwmLinkQuality", uint64_t(uint32_t(quality)), 32));
    ITL_DIAG(setProperty("ItlwmLinkQualityResult", uint64_t(uint32_t(result)), 32));
}
#endif
