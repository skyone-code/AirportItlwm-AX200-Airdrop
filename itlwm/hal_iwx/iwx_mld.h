/* SPDX-License-Identifier: GPL-2.0-only */
/* MLD firmware ABI used by AX200 fw77 (MAC_CONFIG v1, LINK_CONFIG v1,
 * STA_CONFIG v1, RX_BAID v2.1, SCD_QUEUE_CONFIG v3). Layouts follow
 * Linux iwlwifi fw/api/mac-cfg.h and PR180's fw83 translation, adjusted
 * for the fw77 MAC_CONFIG client data version (v1).
 */
#ifndef IWX_MLD_H
#define IWX_MLD_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>

struct iwx_mld_client_v1 {
    uint32_t is_assoc, assoc_id, data_policy, ctwin;
} __attribute__((packed));

struct iwx_mld_mac_v1 {
    uint32_t id_and_color, action, mac_type;
    uint8_t local_addr[6];
    uint16_t reserved_addr;
    uint32_t filter_flags;
    uint16_t he_support, he_ap_support;
    uint32_t eht_support, nic_not_ack_enabled;
    struct iwx_mld_client_v1 client;
} __attribute__((packed));

struct iwx_mld_ac_qos {
    uint16_t cw_min, cw_max;
    uint8_t aifsn, fifos_mask;
    uint16_t edca_txop;
} __attribute__((packed));

struct iwx_mld_he_backoff {
    uint16_t cwmin, cwmax, aifsn, mu_time;
} __attribute__((packed));

struct iwx_mld_link_v1 {
    uint32_t action, link_id, mac_id, phy_id;
    uint8_t local_addr[6];
    uint16_t reserved_addr;
    uint32_t modify_mask, active, listen_lmac, cck_rates, ofdm_rates;
    uint32_t preamble, slot, protection, qos;
    struct iwx_mld_ac_qos ac[5];
    uint8_t htc_ext, ecwmin, ecwmax, ndp;
    struct iwx_mld_he_backoff trig[4];
    uint32_t bi, dtim;
    uint16_t puncture, rts;
    uint32_t flags, flags_mask;
    uint8_t ref_addr[6];
    uint16_t reserved_ref;
    uint8_t bssid_index, bss_color, spec_link_id, ul_mu_data_disable;
    uint8_t ibss_addr[6];
    uint16_t reserved_ibss;
    uint32_t reserved3[8];
} __attribute__((packed));

struct iwx_mld_sta_v1 {
    uint32_t sta_id, link_id;
    uint8_t peer_mld[6];
    uint16_t reserved_mld;
    uint8_t peer_link[6];
    uint16_t reserved_link;
    uint32_t type, assoc_id, beamform, mfp, mimo, mimo_protection;
    uint32_t ack_enabled, trig_alloc, spacing, max_size, sp_length, uapsd;
    uint8_t pkt_ext[2][5][2];
    uint32_t htc;
} __attribute__((packed));

struct iwx_mld_aux_v1 {
    uint32_t sta_id, lmac_id;
    uint8_t mac_addr[6];
    uint16_t reserved;
} __attribute__((packed));

struct iwx_mld_sec_key_cmd {
    uint32_t action;
    union {
        struct {
            uint32_t sta_mask, key_id, key_flags;
            uint8_t key[32];
            uint8_t tkip_mic_rx_key[8], tkip_mic_tx_key[8];
            uint64_t rx_seq, tx_seq;
        } __attribute__((packed)) add;
        struct {
            uint32_t old_sta_mask, new_sta_mask, key_id, key_flags;
        } __attribute__((packed)) modify;
        struct {
            uint32_t sta_mask, key_id, key_flags;
        } __attribute__((packed)) remove;
    } __attribute__((packed)) u;
} __attribute__((packed));

enum {
    IWX_MLD_MODIFY_ACTIVE = 1U << 0,
    IWX_MLD_MODIFY_RATES = 1U << 1,
    IWX_MLD_MODIFY_PROTECTION = 1U << 2,
    IWX_MLD_MODIFY_QOS = 1U << 3,
    IWX_MLD_MODIFY_BEACON = 1U << 4,
    IWX_MLD_MODIFY_HE = 1U << 5,
    IWX_MLD_FILTER_PROMISC = 1U << 0,
    IWX_MLD_FILTER_CONTROL = 1U << 1,
    IWX_MLD_FILTER_GROUP = 1U << 2,
    IWX_MLD_FILTER_BEACON = 1U << 3,
    IWX_MLD_FILTER_BCAST_PROBE = 1U << 4,
    IWX_MLD_FILTER_PROBE_REQ = 1U << 5,
    IWX_MLD_PROT_TGG = 1U << 0,
    IWX_MLD_PROT_HT = 1U << 1,
    IWX_MLD_PROT_FAT = 1U << 2,
    IWX_MLD_PROT_SELF_CTS = 1U << 3,
    IWX_MLD_KEY_ADD = 1,
    IWX_MLD_KEY_REMOVE = 3,
    IWX_MLD_KEY_CIPHER_CCMP = 0x02,
    IWX_MLD_KEY_MFP = 0x20,
    IWX_MLD_KEY_MCAST = 0x40
};

#define IWX_MLD_MAC_CONFIG_CMD 0x08
#define IWX_MLD_LINK_CONFIG_CMD 0x09
#define IWX_MLD_STA_CONFIG_CMD 0x0a
#define IWX_MLD_AUX_STA_CMD 0x0b
#define IWX_MLD_STA_REMOVE_CMD 0x0c
#define IWX_MLD_STA_DISABLE_TX_CMD 0x0d
#define IWX_MLD_SEC_KEY_CMD 0x18

static_assert(sizeof(struct iwx_mld_mac_v1) == 52, "MAC_CONFIG v1 ABI");
static_assert(offsetof(struct iwx_mld_mac_v1, client) == 36, "MAC client offset");
static_assert(sizeof(struct iwx_mld_link_v1) == 208, "LINK_CONFIG v1 ABI");
static_assert(offsetof(struct iwx_mld_link_v1, ac) == 60, "LINK QoS offset");
static_assert(offsetof(struct iwx_mld_link_v1, bi) == 136, "LINK timing offset");
static_assert(sizeof(struct iwx_mld_sta_v1) == 96, "STA_CONFIG v1 ABI");
static_assert(offsetof(struct iwx_mld_sta_v1, htc) == 92, "STA HTC offset");
static_assert(sizeof(struct iwx_mld_aux_v1) == 16, "AUX_STA v1 ABI");
static_assert(sizeof(struct iwx_mld_sec_key_cmd) == 80, "SEC_KEY v1 ABI");

struct iwx_mld_mac_shadow {
    uint8_t present, link_present, link_active, beacon_set, he_valid, he_support;
    uint32_t phy_id;
    uint32_t mac_type;
    uint8_t node_addr[6], bssid_addr[6];
    uint32_t cck_rates, ofdm_rates, preamble, slot;
    uint32_t protection, filter_flags, qos_flags;
    struct iwx_mld_ac_qos ac[5];
    uint32_t bi, dtim;
    uint32_t is_assoc, assoc_id, data_policy;
    uint8_t he_htc_ext, he_ecwmin, he_ecwmax;
    uint16_t he_rts;
    uint8_t he_bss_color;
    struct iwx_mld_he_backoff he_trig[4];
    uint32_t he_flags, he_flags_mask;
    uint8_t he_ref_addr[6];             /* STA_HE_CTXT ref_bssid_addr -> LINK_CONFIG */
    uint8_t awdl_bssid;                 /* listener: AWDL BSSID currently applied */
    uint8_t rx_ba_ref[16];              /* listener: active RX BA sessions per TID */
    uint16_t rx_ba_count;
};

struct iwx_mld_sta_shadow {
    uint8_t present;
    uint32_t sta_id, link_id;
    uint8_t peer[6];
    uint32_t type, assoc_id, mfp, mimo, spacing, max_size, uapsd, ack_enabled;
    uint8_t pkt_ext[2][5][2];
    uint32_t htc;
    uint16_t rx_ba_tids;                /* active receive BA sessions, bit per TID */
};
#endif
