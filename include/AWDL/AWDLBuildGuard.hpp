#pragma once

// Build allow-list for attaching the AWDL interface.  Native IO80211 layouts
// and tables are release-specific, so an unlisted build keeps ordinary Wi-Fi
// and leaves AWDL detached.  `-awdlanybuild` is the explicit test override.

#include <stddef.h>
#include <string.h>

namespace AWDL {

struct VerifiedBuild {
    const char *osBuild;
    const char *kernel;
};

#if defined(__MAC_14_4) && __IO80211_TARGET == __MAC_14_4
#define AWDL_GUARD_SONOMA 1
constexpr VerifiedBuild kVerifiedBuilds[] = {
    {"23J220", "xnu-10063.141.1.708.2~1/RELEASE_X86_64"},
    {"23J319", "xnu-10063.141.1.710.3~1/RELEASE_X86_64"},
    {"23J520", "xnu-10063.141.1.712.16~1/RELEASE_X86_64"},
    {"23J620", "xnu-10063.141.1.713.39~1/RELEASE_X86_64"},
    {"23J631", "xnu-10063.141.1.713.39~1/RELEASE_X86_64"},
};
#elif defined(__MAC_15_2) && __IO80211_TARGET == __MAC_15_2
#define AWDL_GUARD_SEQUOIA 1
constexpr VerifiedBuild kVerifiedBuilds[] = {
    {"24G419", "xnu-11417.140.69.705.2~1/RELEASE_X86_64"},
    {"24G517", "xnu-11417.140.69.708.3~1/RELEASE_X86_64"},
    {"24G824", "xnu-11417.140.69.711.44~1/RELEASE_X86_64"},
    {"24G830", "xnu-11417.140.69.711.44~1/RELEASE_X86_64"},
    {"24H23",  "xnu-11417.140.69.712.69~1/RELEASE_X86_64"},
    {"24H32",  "xnu-11417.140.69.712.69~1/RELEASE_X86_64"},
    {"24H230", "xnu-11417.140.69.713.47~2/RELEASE_X86_64"},
    {"24H232", "xnu-11417.140.69.713.47~2/RELEASE_X86_64"},
    {"24H241", "xnu-11417.140.69.713.47~2/RELEASE_X86_64"},
};
constexpr const char *kExpectedKernelPrefix = "xnu-11417.140.69.71";
constexpr const char *kExpectedKernelSuffix = "/RELEASE_X86_64";
#else
constexpr VerifiedBuild kVerifiedBuilds[] = {
    {"25G229", "xnu-12377.161.15.700.19~2/RELEASE_X86_64"},
    {"25G241", "xnu-12377.161.15.700.19~2/RELEASE_X86_64"},
    {"25G330", "xnu-12377.161.15.701.48~2/RELEASE_X86_64"},
    {"25G332", "xnu-12377.161.15.701.48~2/RELEASE_X86_64"},
    {"25G342", "xnu-12377.161.15.701.48~2/RELEASE_X86_64"},
    {"25G422", "xnu-12377.161.15.702.20~1/RELEASE_X86_64"},
};
#endif

enum class BuildCheck { Verified, UnknownBuild, UnknownKernel, Expected };

inline bool containsText(const char *haystack, const char *needle)
{
    if (haystack == nullptr || needle == nullptr)
        return false;
    const char first = needle[0];
    if (first == '\0')
        return false;
    size_t n = 0;
    while (needle[n] != '\0')
        ++n;

    const char *cursor = haystack;
    while (cursor[0] != '\0') {
        size_t k = 0;
        while (k < n && cursor[k] == needle[k])
            ++k;
        if (k == n)
            return true;
        ++cursor;
    }
    return false;
}

namespace build_guard_detail {

inline bool kernelListed(const char *kernelVersion, bool &hasExactPair,
                         const char *osBuild)
{
    hasExactPair = false;
    bool listed = false;

    for (const VerifiedBuild &entry : kVerifiedBuilds) {
        if (!containsText(kernelVersion, entry.kernel))
            continue;
        listed = true;
        if (osBuild != nullptr && osBuild[0] != '\0' &&
            strcmp(osBuild, entry.osBuild) == 0)
            hasExactPair = true;
    }
    return listed;
}

}  // namespace build_guard_detail

inline BuildCheck checkBuild(const char *kernelVersion, const char *osBuild)
{
    bool exactPair = false;
    const bool listed = build_guard_detail::kernelListed(
        kernelVersion, exactPair, osBuild);

#ifdef AWDL_GUARD_SEQUOIA
    if (!listed && containsText(kernelVersion, kExpectedKernelPrefix) &&
        containsText(kernelVersion, kExpectedKernelSuffix))
        return BuildCheck::Expected;
#endif

    if (!listed)
        return BuildCheck::UnknownKernel;
    const bool osPresent = osBuild != nullptr && osBuild[0] != '\0';
    const BuildCheck verdict =
        (!osPresent || exactPair) ? BuildCheck::Verified : BuildCheck::UnknownBuild;
    return verdict;
}

inline bool buildPairVerified(const char *kernelVersion, const char *osBuild)
{
    const bool osPresent = osBuild != nullptr && osBuild[0] != '\0';
    if (!osPresent)
        return false;
    return checkBuild(kernelVersion, osBuild) == BuildCheck::Verified;
}

inline const char *buildCheckName(BuildCheck check)
{
    const char *names[] = {
        "verified",
        "unknown-build",
        "unknown-kernel",
        "expected",
    };
    const int index = static_cast<int>(check);
    if (index < 0 || index >= static_cast<int>(sizeof(names) / sizeof(names[0])))
        return "unknown";
    return names[index];
}

}  // namespace AWDL
