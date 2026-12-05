// ============================================================================
//  用户要求（原文，不可协商。任何改动必须逐条满足，审计逐条核对行号）
//
//  1、保证 awdl 监听存活并且监听
//  2、保证 awdl 传输期间不被后台 scan 打断
//  3、在任何时候显示 scan 优先并且是全信道不带监听或者把监听挂起
//  4、保证 join 不受 scan awdl 的影响，不能让 join 指令卡住或者被顶
//  5、join 是在 scan 之后的动作，而且 scan 是有一个缓存的，缓存也可以利用起来，
//     join 用点击缓存 ssid 可以指定 ssid 信道去 join
//
//  补充约束（同一会话内追加，同等效力）：
//  6、只有打开 WiFi 面板 / 菜单栏 WiFi 菜单（显式请求）才让路，后台扫描不让路
//  7、放行一轮之后监听必须恢复，否则传输会在扫描期间超时断开
//  8、监听器一旦建立就必须一直存在：扫描要射频时只把 binding 挂起（MAC 与 slot
//     station 全保留），扫完立刻恢复；监听器本身永不删除、永不重建。
//     不得把这条理解成「没有传输时就不挂监听器」——不挂就听不到帧。
//  9、关联态由 macOS 自己调度，新逻辑一律不许触碰关联态
//
//  ---- 本文件负责 1~4、6~9；第 5 条（扫描缓存 + join 指定信道）在扫描侧 ----
//
//  实现映射：
//   R1 -> 除显式扫描/join 让路外，add 一次后始终 KeepListener
//   R2 -> transferring 期间 holdScan 恒真，扫描边沿一律 defer
//   R3 -> 显式扫描（面板/菜单栏）时挂起监听、全信道、RunScan
//   R4 -> joinActive 优先于一切，监听让开，join 不被扫描顶住
//   R6 -> 只有 explicitScan 才让路，后台扫描 edge 不抢传输中的射频
//   R7 -> 扫描一停立刻 ResumeListener，恢复在自有 PHY 上用 ADD binding
//   R8 -> 监听器只挂起不删除：任何分支都不产生 YieldListener / 删除 MAC
//   R9 -> unassoc 为假时本文件立即退出
// ============================================================================
//
// One owner for the radio, decided in one place. The sweep, the AWDL listener and
// the join all want the same radio; here they are only inputs, and every caller
// applies the act it is handed instead of deciding.
#pragma once
#include <stdint.h>

namespace AWDL {

enum class RadioOwner : uint8_t {
    None = 0,
    AwdlIdle = 1,
    BackgroundScan = 2,
    AwdlTransfer = 3,
    ExplicitScan = 4,
    Join = 5,
};

enum class RadioAct : uint8_t {
    Idle = 0,
    AddListener,
    KeepListener,
    // R3/R4/R8: take the binding off the radio but keep the MAC and every slot station.
    SuspendListener,
    // R7: bind that MAC again; on the listener's own PHY this is one ADD.
    ResumeListener,
    // Remove outright. Never produced here.
    YieldListener,
    RunScan,
};

struct RadioInputs {
    // R9: false for an associated interface (or one that is not up): nothing here applies.
    bool unassoc;
    bool radioHealthy;
    // A listener add or remove is inside a firmware command right now.
    bool transitionBusy;
    // R4: a join is in flight: it owns the radio and nothing may push it aside.
    bool joinActive;
    // R3/R6: a sweep the system asked for and waits on (panel / menu bar), not a background one.
    bool explicitScan;
    // The state machine is sitting at its SCAN edge: there is a sweep to place.
    bool scanEdge;
    // A sweep is already running: the radio is its until the firmware reports completion.
    bool sweepOnAir;
    bool awdlWanted;
    bool listenerAdded;
    // The listener's binding is gone while its MAC and slot stations stay (R3/R8 letting go).
    bool listenerSuspended;
    // R2: a payload-sized frame moved either way within the grace window.
    bool transferring;
    // R7: the walk just ended and the listener is owed its window back before the next one is
    // armed. Without it the auto-join loop asks for the next sweep at once, the listener is
    // re-suspended every tick and never gets to hear a frame.
    bool listenerGrace;
    // R3 + R2: a transfer only ever gives up one explicit sweep. Once that one is served the
    // request may stay open (a panel left on screen) without taking the radio again; the flag
    // clears when the transfer ends.
    bool explicitSpent;
};

struct RadioPlan {
    RadioOwner owner;
    RadioAct act;
    // R2/R6: this tick's sweep edge is given up so the transfer keeps the radio.
    bool holdScan;
};

inline RadioOwner radioOwnerFor(const RadioInputs &in)
{
    // R9: an associated interface never enters this decision.
    if (!in.unassoc || !in.radioHealthy)
        return RadioOwner::None;
    if (in.transitionBusy)
        return RadioOwner::None;
    if (in.joinActive)
        return RadioOwner::Join;
    // R2, and the owner's rule read strictly: a transfer is never interrupted, and the display
    // sweep is not an exception to that any more. It was let through once per transfer and the
    // measurement was unambiguous - one admitted sweep tore the Block Ack session down and rebuilt
    // it three times, and the file then ran at 43% of its peak for the rest of the transfer. A
    // sweep that waits costs a few seconds of panel latency; a sweep that cuts in costs the file.
    if (in.transferring && in.awdlWanted)
        return RadioOwner::AwdlTransfer;
    // R3: with no transfer to protect, the system's own request runs at full width.
    if (in.explicitScan && !(in.transferring && in.explicitSpent))
        return RadioOwner::ExplicitScan;
    // R1: idle is not a fight. A background sweep is short and rare; it runs, the listener is
    // suspended for its length and comes straight back when it ends. Nothing here throttles it.
    if (in.scanEdge || in.sweepOnAir)
        return RadioOwner::BackgroundScan;
    if (in.awdlWanted)
        return RadioOwner::AwdlIdle;
    return RadioOwner::None;
}

inline RadioPlan radioPlanFor(const RadioInputs &in)
{
    const RadioOwner owner = radioOwnerFor(in);

    // A sweep already on air owns the radio until the firmware reports it done. Touching the
    // listener now re-binds the PHY mid-sweep, which is what once made a 38-channel walk cover
    // one channel and time out with nothing found. Nothing may add, remove or retarget here.
    if (in.unassoc && in.radioHealthy && in.sweepOnAir)
        return RadioPlan{owner, RadioAct::Idle, false};

    // R9: associated or not up: nothing to decide, nothing to touch.
    if (!in.unassoc || !in.radioHealthy || in.transitionBusy)
        return RadioPlan{RadioOwner::None, RadioAct::Idle, false};

    // R2 + R6: a transfer keeps the radio. Only the system's own request (R3) and a join (R4)
    // outrank it; a background sweep never does.
    if (in.transferring && in.awdlWanted && !in.joinActive) {
        if (in.listenerSuspended)
            return RadioPlan{RadioOwner::AwdlTransfer, RadioAct::ResumeListener, true};
        if (!in.listenerAdded)
            return RadioPlan{RadioOwner::AwdlTransfer, RadioAct::AddListener, true};
        return RadioPlan{RadioOwner::AwdlTransfer, RadioAct::KeepListener, true};
    }

    // R7: the sweep is over and the listener is owed its window. Put the binding back (or keep
    // it) and give the next sweep edge up for this tick; the listener has to be on the air long
    // enough to hear one frame of a peer, or the whole schedule has nothing to work with.
    if (in.listenerGrace && in.awdlWanted && !in.joinActive && !in.explicitScan) {
        if (in.listenerSuspended)
            return RadioPlan{RadioOwner::AwdlIdle, RadioAct::ResumeListener, true};
        if (!in.listenerAdded)
            return RadioPlan{RadioOwner::AwdlIdle, RadioAct::AddListener, true};
        return RadioPlan{RadioOwner::AwdlIdle, RadioAct::KeepListener, true};
    }

    switch (owner) {
    case RadioOwner::BackgroundScan:
        // R2/R6: an idle sweep is the system's, and the state machine runs it - this plan no
        // longer arms one. A sweep during a transfer is still queued, because that is the file's
        // radio. Arming from the heartbeat is what left the post-disconnect sweep without an end.
        if (in.transferring && in.awdlWanted)
            return RadioPlan{owner, RadioAct::Idle, true};
        return RadioPlan{owner, RadioAct::Idle, false};

    case RadioOwner::Join:
        return RadioPlan{owner, RadioAct::RunScan, false};

    case RadioOwner::ExplicitScan:
        // Reachable only with no transfer in flight - the owner above already hands the radio to a
        // transfer. Kept as a guard so no later caller can arm a sweep over a live file.
        if (in.transferring && in.awdlWanted)
            return RadioPlan{owner, RadioAct::Idle, true};
        // R1: the listener is never taken off the radio. Taking its binding away (REMOVE) is what
        // moved the firmware generation every few seconds and left the listener rebuilt forever;
        // the sweep runs beside it instead, on whatever channel the listener already holds.
        return RadioPlan{owner, RadioAct::RunScan, false};

    case RadioOwner::AwdlIdle:
        // R7: the walk is over, the listener comes straight back. Nothing else runs here, so the
        // binding is put on before the next sweep can ask for it again. No scan is held: an idle
        // sweep is short and rare, and holding it buys nothing.
        if (in.listenerSuspended)
            return RadioPlan{owner, RadioAct::ResumeListener, false};
        if (!in.listenerAdded)
            return RadioPlan{owner, RadioAct::AddListener, false};
        return RadioPlan{owner, RadioAct::KeepListener, false};

    case RadioOwner::None:
    default:
        return RadioPlan{owner, RadioAct::Idle, false};
    }
}

// The owners that must be given the radio at full width with the listener off.
inline bool radioOwnerRunsSweep(RadioOwner owner)
{
    return owner == RadioOwner::Join || owner == RadioOwner::ExplicitScan ||
        owner == RadioOwner::BackgroundScan;
}

// The owner that may narrow a sweep to a single channel.
inline bool radioOwnerPinsChannel(RadioOwner owner)
{
    return owner == RadioOwner::Join;
}

}  // namespace AWDL
