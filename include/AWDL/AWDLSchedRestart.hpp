// AirDrop scheduler generation policy: after a firmware restart, only a fault
// restart consumes the fault budget; a planned restart resumes directly.
#pragma once
#include <stdint.h>

namespace AWDL {

constexpr bool isFaultRestartSite(unsigned site)
{
    switch (site) {
    case 2:
    case 6:
    case 10:
    case 12:
        return false;
    default:
        return true;
    }
}

constexpr unsigned kSchedFaultsInWindow = 3;
constexpr uint64_t kSchedFaultWindowUS = 30ULL * 60 * 1000000;
constexpr unsigned kSchedPauses = 2;
constexpr uint64_t kSchedPauseUS[kSchedPauses] = {
    10ULL * 60 * 1000000,
    30ULL * 60 * 1000000,
};

enum class SchedGenAction { Resume, ResumeAfterFault, Pause, Stop };

struct SchedFaultPolicy {
    uint64_t faultUS[kSchedFaultsInWindow] = {};
    unsigned next = 0;
    unsigned pauses = 0;
    uint32_t faults = 0;

    unsigned inWindow(uint64_t now) const
    {
        unsigned count = 0;
        for (uint64_t stamp : faultUS) {
            if (!stampActive(stamp, now))
                continue;
            ++count;
        }
        return count;
    }

    SchedGenAction onNewGeneration(bool fault, bool safe, uint64_t now,
                                   uint64_t *resumeAtUS)
    {
        if (!fault)
            return SchedGenAction::Resume;

        ++faults;
        if (!safe)
            return SchedGenAction::Stop;

        recordFault(now);

        if (inWindow(now) < kSchedFaultsInWindow)
            return SchedGenAction::ResumeAfterFault;
        if (pauses >= kSchedPauses)
            return SchedGenAction::Stop;

        armPause(resumeAtUS, now);
        return SchedGenAction::Pause;
    }

private:
    bool stampActive(uint64_t stamp, uint64_t now) const
    {
        return stamp != 0 && now >= stamp &&
            (now - stamp) < kSchedFaultWindowUS;
    }

    void recordFault(uint64_t now)
    {
        faultUS[next] = now != 0 ? now : 1;
        next = (next + 1) % kSchedFaultsInWindow;
    }

    void armPause(uint64_t *resumeAtUS, uint64_t now)
    {
        if (resumeAtUS != nullptr)
            *resumeAtUS = now + kSchedPauseUS[pauses];
        ++pauses;
    }
};

}  // namespace AWDL
