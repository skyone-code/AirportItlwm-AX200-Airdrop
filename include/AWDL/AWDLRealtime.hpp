// #155 / #154: the realtime lease shared by llw0 (Continuity Camera) and the radio's send gate.
//
// The camera session is a realtime traffic registration: native registers it on awdl0's peer manager,
// the frames travel on llw0, and the radio's schedule gate and ch6 excursion were written for bulk
// transfers that can wait. While the lease is live the gate does not hold those frames, ch6 is not
// scheduled, and AWDL data goes out on EDCA_AC_VO. Every llw0 frame and every registration refreshes it.
//
// The 30 s lease of the native path expires mid-stream (a fixed window, no refresh); this one is
// rolling, 5 s of silence ends it, which for a camera session means the session is gone.
#pragma once
#include <stdint.h>

namespace AWDL {

// Defined in ItlIwx.cpp. The radio owns the timing: it is the only place that sees both the gate and
// the schedule.
extern uint64_t realtimeLeaseUS;

// The open socket, not the traffic: llw0 stays enabled for the whole life of a Continuity/AWDL data
// socket, including the stalls where not a single frame arrives. The ch6 excursion is kept out on this
// state alone, because a gate driven by traffic closes itself in exactly the situation it exists for:
// the radio leaves 149, the peer's data connection drops, no frame arrives, the lease lapses, ch6 stays.
extern uint64_t realtimeSessionUS;

// A closed socket still gets this much grace: the drop that closed it is the moment ch6 must not
// return, or the peer's re-connect attempt lands on a channel the listener has left again.
extern uint64_t realtimeHoldUntilUS;

constexpr uint64_t kRealtimeHoldUS = 10000000;

constexpr uint64_t kRealtimeLeaseUS = 5000000;

inline void touchRealtime(uint64_t nowUS)
{
    if (nowUS)
        realtimeLeaseUS = nowUS;
}

inline bool realtimeActive(uint64_t nowUS)
{
    return realtimeLeaseUS != 0 && nowUS >= realtimeLeaseUS && nowUS - realtimeLeaseUS < kRealtimeLeaseUS;
}

inline void setRealtimeSession(uint64_t nowUS)
{
    realtimeSessionUS = nowUS ? nowUS : 1;
    realtimeHoldUntilUS = 0;
}

inline bool realtimeSessionUp()
{
    return realtimeSessionUS != 0;
}

// Counts a socket that had been receiving: a clean never-used session is not worth holding the radio on 149 for.
inline void holdRealtime(uint64_t nowUS)
{
    if (nowUS)
        realtimeHoldUntilUS = nowUS + kRealtimeHoldUS;
}

inline bool realtimeHeld(uint64_t nowUS)
{
    return realtimeHoldUntilUS != 0 && nowUS < realtimeHoldUntilUS;
}

inline uint64_t realtimeHoldRemainingUS(uint64_t nowUS)
{
    return realtimeHeld(nowUS) ? realtimeHoldUntilUS - nowUS : 0;
}

inline void clearRealtimeSession()
{
    realtimeSessionUS = 0;
    realtimeHoldUntilUS = 0;
}

inline void clearRealtimeLease()
{
    realtimeLeaseUS = 0;
}

}  // namespace AWDL
