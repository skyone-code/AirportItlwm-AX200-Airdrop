//
//  AWDLBuildGuard.cpp
//  AirportItlwm
//
//  Startup gate for AirDrop/AWDL on this macOS build.  Both the kernel
//  allow-list and Apple's IO80211AWDLProtocol table must agree.
//  -awdlanybuild bypasses only the allow-list, never the table;
//  -awdloff refuses both.  A refused gate leaves plain Wi-Fi running.
//

#include <IOKit/IOLib.h>
#include <libkern/version.h>
#include <sys/sysctl.h>
#include <AWDL/AWDLBuildGuard.hpp>

// The tested flag set is on by default.  -awdlnodefaults restores the old
// rule: only explicitly present flags count, and none means plain Wi-Fi.
bool featureDefaults()
{
    static int cached = -1;
    if (cached == 0 || cached == 1)
        return cached != 0;

    int probe = 0;
    const bool legacy =
        PE_parse_boot_argn("-awdlnodefaults", &probe, sizeof(probe));
    cached = legacy ? 0 : 1;
    return cached != 0;
}

// One flag: on by default or when present.  "-awdlno<flag>" wins over the
// positive spelling and disables it.
bool featureEnabled(const char *name)
{
    int probe = 0;
    const char *kPrefix = "-awdl";
    const size_t prefixBytes = strlen(kPrefix);

    auto negativeWins = [&]() -> bool {
        if (name == nullptr)
            return false;
        if (strncmp(name, kPrefix, prefixBytes) != 0)
            return false;
        char negative[64];
        const int written = snprintf(negative, sizeof(negative),
                                     "-awdlno%s", name + prefixBytes);
        const bool fits = written < static_cast<int>(sizeof(negative));
        return fits && PE_parse_boot_argn(negative, &probe, sizeof(probe));
    };

    if (negativeWins())
        return false;
    if (featureDefaults())
        return true;
    return PE_parse_boot_argn(name, &probe, sizeof(probe));
}

#if !defined(AWDL_NATIVE)
// A target without the AirDrop port must not name Apple's AWDL classes.
bool buildAllowed() { return false; }
bool buildVerified() { return false; }
bool buildForced() { return false; }
const char *buildStatus()
{
    return "unavailable: AirDrop isn't ported to this macOS version yet";
}
#else

extern "C" {
extern const uintptr_t skyNativeAWDLProtocolVtable[]
    __asm__("__ZTV19IO80211AWDLProtocol");
void itlAnchorAWDLProtocolD1() __asm__("__ZN19IO80211AWDLProtocolD1Ev");
void itlAnchorWakeFlags()
    __asm__("__ZN25IOSkywalkNetworkInterface21getSupportedWakeFlagsEPj");
void itlAnchorInterfaceCCA()
    __asm__("__ZN23IO80211SkywalkInterface15setInterfaceCCAE18apple80211_channeli");
void itlAnchorStatsDump()
    __asm__("__ZN23IO80211SkywalkInterface9statsDumpEv");
#if defined(AWDL_GUARD_SEQUOIA) || defined(AWDL_GUARD_SONOMA)
void itlAnchorVirtualInit()
    __asm__("__ZN23IO80211VirtualInterface4initEP17IO80211ControllerP10ether_addrjPKc");
#else
void itlAnchorSyncDPSStats()
    __asm__("__ZN23IO80211SkywalkInterface12syncDPSStatsEP26apple82011_postMessage_dps");
#endif
void itlAnchorReserved15()
    __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface15Ev");
void itlAnchorPureVirtual() __asm__("___cxa_pure_virtual");
}

namespace {

struct VtableAnchor {
    unsigned slot;
    uintptr_t value;
};

enum class GateResult {
    TableBlocked,
    Verified,
    Expected,
    Forced,
    Unlisted,
};

struct GateRow {
    int allowed;
    bool verified;
    bool forced;
    const char *status;
};

int gAllowed = -1;
bool gVerified = false;
bool gForced = false;
bool gAnyBuild = false;
const char *gStatus = "not-checked";
char gPairStatus[96];

bool vtableMatches()
{
    const uintptr_t *entry = skyNativeAWDLProtocolVtable + 2;
    const uintptr_t pure = (uintptr_t)&itlAnchorPureVirtual;

#if defined(AWDL_GUARD_SONOMA)
    // 23J631 Kernel Debug Kit: 547 slots, 62 AWDL pure virtuals from 485.
    const VtableAnchor anchors[] = {
        {0, (uintptr_t)&itlAnchorAWDLProtocolD1},
        {297, (uintptr_t)&itlAnchorWakeFlags},
        {379, (uintptr_t)&itlAnchorInterfaceCCA},
        {420, (uintptr_t)&itlAnchorStatsDump},
        {446, (uintptr_t)&itlAnchorVirtualInit},
        {484, (uintptr_t)&itlAnchorReserved15},
        {485, pure},
        {546, pure},
        {547, 0},
    };
#elif defined(AWDL_GUARD_SEQUOIA)
    const VtableAnchor anchors[] = {
        {0, (uintptr_t)&itlAnchorAWDLProtocolD1},
        {299, (uintptr_t)&itlAnchorWakeFlags},
        {380, (uintptr_t)&itlAnchorInterfaceCCA},
        {415, pure},   // setMacAddress is pure in IO80211SkywalkInterface here
        {420, (uintptr_t)&itlAnchorStatsDump},
        {460, (uintptr_t)&itlAnchorVirtualInit},
        {499, (uintptr_t)&itlAnchorReserved15},
        {500, pure},
        {562, pure},
        {563, 0},
    };
#else
    // 25G241 Tahoe.
    const VtableAnchor anchors[] = {
        {0, (uintptr_t)&itlAnchorAWDLProtocolD1},
        {300, (uintptr_t)&itlAnchorWakeFlags},
        {380, (uintptr_t)&itlAnchorInterfaceCCA},
        {420, (uintptr_t)&itlAnchorStatsDump},
        {460, (uintptr_t)&itlAnchorSyncDPSStats},
        {504, (uintptr_t)&itlAnchorReserved15},
        {505, pure},
        {567, pure},
        {568, 0},
    };
#endif

    const size_t anchorCount = sizeof(anchors) / sizeof(anchors[0]);
    for (size_t k = 0; k < anchorCount; ++k) {
        if (entry[anchors[k].slot] != anchors[k].value)
            return false;
    }
    return true;
}

GateResult classifyBuild(bool tableOk, AWDL::BuildCheck build, bool anyBuild)
{
    if (!tableOk)
        return GateResult::TableBlocked;
    switch (build) {
    case AWDL::BuildCheck::Verified:
        return GateResult::Verified;
#ifdef AWDL_GUARD_SEQUOIA
    case AWDL::BuildCheck::Expected:
        return GateResult::Expected;
#endif
    default:
        break;
    }
    return anyBuild ? GateResult::Forced : GateResult::Unlisted;
}

} // namespace

bool buildAllowed()
{
    if (gAllowed >= 0)
        return gAllowed == 1;

    int probe = 0;
    if (PE_parse_boot_argn("-awdloff", &probe, sizeof(probe))) {
        gStatus = "off: -awdloff";
        gAllowed = 0;
        IOLog("AirportItlwm: AirDrop %s\n", gStatus);
        return false;
    }

    const bool anyBuild =
        PE_parse_boot_argn("-awdlanybuild", &probe, sizeof(probe));
    gAnyBuild = anyBuild;

    const AWDL::BuildCheck build = AWDL::checkBuild(version, nullptr);
    const GateResult result = classifyBuild(vtableMatches(), build, anyBuild);

    GateRow rows[] = {
        {0, false, false, "blocked: IO80211AWDLProtocol table differs"},
        {1, true, false, "verified"},
        {1, false, false, "expected: macOS 15.8.x kernel not checked offline"},
        {1, false, true, "unverified build, allowed by -awdlanybuild"},
        {0, false, false, "blocked: unverified macOS build"},
    };
    const GateRow &row = rows[static_cast<size_t>(result)];

    gStatus = row.status;
    gAllowed = row.allowed;
    gVerified = row.verified;
    gForced = row.forced;

    IOLog("AirportItlwm: AirDrop %s\n", gStatus);
    return gAllowed == 1;
}

// Verified means both the kernel and its paired macOS build are listed.  A
// forced run covers an unknown kernel, an expected Sequoia kernel, or a listed
// kernel with an unlisted user-space build.
bool buildVerified();

bool buildForced()
{
    const bool opened = buildAllowed();
    return opened && (gForced || (gAnyBuild && !buildVerified()));
}

bool buildVerified()
{
    static int pairState = -1;
    const bool gateOpen = buildAllowed() && gVerified;
    if (!gateOpen)
        return false;
    if (pairState >= 0)
        return pairState != 0;

    char osBuild[32] = {};
    size_t length = sizeof(osBuild) - 1;
    const int rc =
        sysctlbyname("kern.osversion", osBuild, &length, nullptr, 0);
    if (rc != 0 || osBuild[0] == '\0')
        return false;   // Still unknown; remain off and ask again later.

    const bool paired = AWDL::buildPairVerified(version, osBuild);
    pairState = paired;
    if (paired)
        return true;

    snprintf(gPairStatus, sizeof(gPairStatus),
             "allowed: kernel verified, macOS build %s not verified", osBuild);
    gStatus = gPairStatus;
    IOLog("AirportItlwm: AirDrop %s; the master indication copy and packet counters %s\n",
          gStatus, gAnyBuild ? "run anyway (-awdlanybuild)" : "stay off");
    return false;
}

const char *buildStatus()
{
    (void)buildAllowed();
    return gStatus;
}

#endif
