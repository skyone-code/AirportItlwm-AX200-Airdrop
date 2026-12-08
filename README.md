<div align="center">

# AirportItlwm · AWDL / AirDrop (Tahoe)

**Intel 无线网卡上的 AWDL / AirDrop 实现分支。**

</div>

## 目录

- [适用环境](#适用环境)
- [系统功能](#系统功能)
- [AirDrop 传输速度](#airdrop-传输速度)
- [AWDL 实现](#awdl-实现)
- [伴生接口 llw0](#伴生接口-llw0)
- [与 macOS 的原生接线](#与-macos-的原生接线)
- [固件](#固件)
- [仓库结构](#仓库结构)
- [构建](#构建)
- [安装](#安装)
- [装完怎么验](#装完怎么验)
- [已知限制](#已知限制)
- [参考来源](#参考来源)
- [上游与许可](#上游与许可)

## 适用环境

- macOS Tahoe 26.7.x（Darwin 25）
- Intel 无线网卡，PCIe；固件表里带的型号理论上都支持（实测为 AX200）
- OpenCore 注入；依赖 Lilu
- Sequoia / Sonoma 的 target 在工程里存在，但未实测

## 系统功能

| 功能 | 状态 | 说明 |
| :--- | :---: | :--- |
| AirDrop 双向 | ✅ 可用 | 走 awdl0 |
| 两台 Apple 设备同时发送到 Mac | ✅ 可用 | 实测通过 |
| 即时热点加入 | ✅ 可用 | 需要把手机热点网络扫出来：隐藏热点只答 probe，定向扫描结果进缓存 |
| 无线互通相机 | ✅ 可用 | 需配合 MagicHook；媒体流走 llw0 |
| 随航 | ⏳ 未测 | 与互通相机同一入口（llw0） |
| 推送 / iMessage 走 Wi-Fi | ✅ 可用 | 依赖链路质量上报，见下 |

## AirDrop 传输速度

> 口径：AirDrop 单文件，`sharingd` 的上传阶段时长，十进制 MB/s = 文件字节 / 时长 / 1,000,000。测试手机为 iPhone 15 Pro，Mac 与 iPhone 均未关联 Wi-Fi。

| 方向 | 速率 | 条件 |
| :--- | ---: | :--- |
| Mac → iPhone | 约 47 MB/s | 单文件 1.98GB，同房间 5GHz |
| iPhone → Mac | 约 95 MB/s | 同上 |

发送方向的瓶颈不在空口，在 macOS 用户态发送器：`sharingd` 的 QUIC 路径每包约 39–50 µs 花在 block 拷贝/释放、引用计数、Swift 独占性检查上，与包长无关，单核跑满 100%。换固件或调聚合参数都动不了这一段。

## AWDL 实现

### 监听器与生命周期

- 未关联 Wi-Fi 时监听器常驻，不随空闲、扫描、显示唤醒拆除
- 断关联后清状态、重走开机序列（RESET-once + REMOVE→ADD + DELBA）
- 排空超时改为**重建**而不是终结，避免一次超时打死监听器
- 离开网络前向对端发 deauth（reason 3）
- 混杂模式下提前丢弃非本机的短控制帧，减少无效唤醒

### 调度与相位

- election / master 选择，按 macOS 的 plan 跟随（`AWDLPeerSchedule`）
- peer slot 相位判定：新 peer 从速率阶梯低端起步，避免首次就用 2×2 MCS 11 打死对端
- 关联态下完全不介入 AWDL 调度

### sync 帧

- PSF / AW / channel sequence 按 macOS 口径生成
- TLV4 写入**实际发射信道**与 PHY 发送时间
- master counter 取模板自身计数，不另起
- Master Indication 保留 macOS 自己的 rate TLV

### peer cache

- 接受 opcode 6 更新
- 按 D1 口径上报单播活动时间，空闲后首包不再掉到路由器速率

### 通道共存

- 协同信道 149 与主信道分时
- 关联后 AWDL 与 STA 共用 80MHz 时按 `SUSPEND AWDL` 让位，避免 STA 被踢

### 数据面：BA / A-MSDU / HE

- **Block Ack**：ADDBA/TLC 会话、`d2_baRefill` 补帧、窗口 64（收端不接受大 bitmap，聚合本就被限制在 HT 尺寸）
- **A-MSDU**：单包上限 11,454，一次最多 2 子帧，塞不下按原序单发
- **HE**：station 级 HE 上下文下发，速率阶梯 `{7,7,7,7,8,9,10,11}`，MCS 10/11 即 1024-QAM
- **HE 降级**：自身发送窗口偏大且 ACK 偏差时先封到 MCS 9（放弃 1024-QAM、保留 HE framing），仍不达标才退出 HE 回 VHT；封顶按 session 复位，peer 新会话从满 HE 重新开始
- **多 peer**：两台 Apple 设备同时向 Mac 发送，实测通过

## 伴生接口 llw0

awdl0 起来后，wifip2pd 会请求再建一个低延迟接口（请求 293，`COMPANION_SKYWALK_IF_CREATE`）。实现按 Apple 的建法：role 2、父接口 awdl0、BSD 前缀 `llw`，注册成 Skywalk 以太网接口。

- 空口没有低延迟模式：llw0 发出的帧直接进 awdl0 的发送环，和 awdl0 用同一组 peer；收方向在帧上分拣，模拟 Apple 由固件做的判断
- 互通相机与随航共用这个入口：目标 peer 和注册名都取自 macOS 自己发出的 traffic registration（相机是 `MPRemoteCamera`，随航是 `sidecar`），驱动按同名、同地址再注入一次（`0x40 | 0x1000`，后者选 realtime group），注入成功后才把 peer manager 切到 realtime 数据模式。没有硬编码 peer；macOS 没注册时实时模式保持关闭，会话切换（相机 ↔ 随航）会为新 peer 重新注册
- 随航尚待实测

## 与 macOS 的原生接线

- **链路质量**：Tahoe 上 `IO80211SkywalkInterface::setLQM` 是空实现、旧路径的 `setLinkQualityMetric` 已停用，en0 的 `LinkQuality` 会一直停在 `-2`(off)，apsd 因此不走 Wi-Fi，推送和 iMessage 全失败。这里直接调 `IOSkywalkNetworkInterface::reportLinkQuality`，按 RSSI 报 100 / 50 / 10；Sonoma 没有 WCL，用同款补线
- **traffic registration**：`APPLE80211_IOC_AWDL_PEER_TRAFFIC_REGISTRATION` 收到后转给 `IO80211AWDLPeerManager::setAwdlPeerTrafficRegistration`，互通相机的注册走的就是这条 native 路径
- **改 MAC 不重载固件**：`planMacUpdate` 分 Invalid / Busy / Unchanged / Change 四态，只在真正变化时下发，避免为改地址重启固件
- **国家码**：`itlwm_cc` 可直接指定，覆盖从周边网络学到的结果
- **apple80211 请求面**：STA 侧 59 个请求号、虚拟接口侧 40 个请求号都有实现，不再落到父类的空实现

## 固件

```text
itlwm/firmware/*.ucode              git 跟踪
        ↓ scripts/zlib_compress_fw.py
include/FwBinary.cpp               生成物，.gitignore 排除
        ↓ Xcode 直接编译
kext 内嵌固件表
```

重新生成：

```sh
python3 scripts/zlib_compress_fw.py include/FwBinary.cpp itlwm/firmware
```

## 仓库结构

| 路径 | 角色 |
| :--- | :--- |
| `AirportItlwm/` | 上层 kext：`AirportItlwmV2.cpp`（主体与特性开关）、`AirportAWDL.cpp`（AWDL 虚拟接口）、`AirportLLWInterface.cpp`（llw0 伴生接口与 realtime 注册）、`AirportSTAIOCTL.cpp` / `AirportVirtualIOCTL.cpp`（apple80211 请求面）、`AirportItlwmSkywalkInterface.cpp`（Skywalk 接口与链路质量）、`WCL/`（扫描缓存、链路质量、地址变更）、`AWDLBuildGuard.cpp`（版本门与 feature 开关） |
| `itlwm/hal_iwx/ItlIwx.cpp` | 驱动核心，29,908 行：AWDL 共存、调度、BA、A-MSDU、HE、固件加载 |
| `include/AWDL/` | 35 个协议头（election、schedule、BlockAck、Amsdu、PeerSlot…） |
| `itl80211/` | 802.11 栈 |
| `scripts/` | 固件嵌入生成器 |

## 构建

```sh
xcodebuild -project AirportItlwm.xcodeproj \
  -scheme AirportItlwm-Tahoe -configuration Release \
  -derivedDataPath ./build ONLY_ACTIVE_ARCH=NO build
```

产物 `build/Build/Products/Release/AirportItlwm.kext`。

## 安装

**发行包**：`install.command` 一键完成——

定位本次 OpenCore 引导的 EFI → 备份 `config.plist` →
只替换 `AirportItlwm.kext` 与 `BlueToolFixup.kext` 及其 `Kernel > Add` 条目 →
`plutil -lint` 与指纹回读。

**手动装**：两个 kext 都要放，只装 AirportItlwm 的话 Wi-Fi 能用但蓝牙不工作。

1. `AirportItlwm.kext` → `EFI/OC/Kexts/`，`Kernel > Add` 加一条（`Contents/MacOS/AirportItlwm`，`MinKernel 25.0.0`）
2. `BlueToolFixup.kext` → `EFI/OC/Kexts/`，`Kernel > Add` 加一条（`Contents/MacOS/BlueToolFixup`，`MinKernel 25.0.0`，`MaxKernel 25.99.99`）
3. 两条都排在 Lilu 之后，然后重启

## 装完怎么验

四条，从上往下，任何一条不符合就停在那里查。

1. **驱动起来了**

```sh
kextstat | grep -i itlwm
```

应显示 `2.5.20`。

2. **AWDL 接口在**

```sh
ifconfig awdl0
```

状态 `UP`，有 `fe80::` 链路本地地址。没有 `awdl0`，后面的计数就全是零。

3. **HE 在工作**（发几次文件后再看）

```sh
ioreg -l -w0 | grep -E '"AWDL_Coex(HeFrames|HeMcsCaps|HeDemotes)"'
```

`AWDL_CoexHeFrames` 持续增长，说明 HE 帧在走。`AWDL_CoexHeMcsCaps` 大于零不算故障，那表示按自身发送窗口自动收窄过速率档；只有 `AWDL_CoexHeDemotes` 大于零才是 HE 退回了 VHT。

4. **发送侧聚合在跑**

```sh
ioreg -l -w0 | grep -E '"AWDL_BaTx(State|Frames|AskRounds|QueuedMax)"'
```

`AWDL_BaTxFrames` 应持续增长。全部为零说明这条通路没有建立，带上这个输出提 issue。

## 已知限制

- **Mac → iPhone 仍比反向慢。** 实测同机（iPhone 15 Pro，双方均未关联 Wi-Fi）：Mac → iPhone 约 47 MB/s，iPhone → Mac 约 95 MB/s。瓶颈不在内核侧：`sharingd` 单进程约 103% CPU，每包 39–50 µs 花在 block copy/release（38.5%）、objc 派发（18.9%）、Swift 独占性检查（9.6%），`memmove` 只占 2.2%。这部分是 macOS 用户态实现，本项目改不到。
- **HE 是机会式的，单链路封顶 MCS 9。** 测速时看到 MCS 停在 9 档是自适应结果，不代表没开 HE；判据是上面两个计数，`HeMcsCaps` 增长即封顶、`HeDemotes` 增长才是退回 VHT。
- **AX200 的固件是 72。** 本版本内嵌 `iwlwifi-cc-a0-72.ucode`（只有 AX200 用 72），不要用旧固件的 kext 混装。
- **未测项**：160 MHz 共存布局。

## 参考来源

- **驱动核心与 802.11 栈**：qcwap 的 itlwm（`itlwm/`、`itl80211/`），经 laobamac 的 AirportItlwm 2.4.0 移植到 Tahoe
- **AWDL 协议**：OWL（Open Wireless Link），election、channel sequence、peer schedule 等按它的口径实现，Apple 的 election 规则另做一套对照（`AWDLElection.hpp` 的 `runApple`）
- **硬件驱动**：OpenBSD 的 `if_iwx.c`（v1.43，Stefan Sperling / genua gmbh，BSD），其上游是 Linux iwlwifi 里 BSD 许可的源模块
- **固件**：linux-firmware 的 iwlwifi ucode，许可见 `itlwifi-firmware-license/`
- **802.11 协议栈与加密**：OpenBSD net80211 与 libc crypto（`itl80211/openbsd/`）
- **IO80211 接口定义**：按系统版本存放于 `include/Airport/`（macOS 14 / 15 / 26）
- **接口行为**：按 macOS 26 上 Apple 驱动的实际调用方式对齐
- **扫描、国家码、共存等规格**：对照 Linux iwlwifi（`iwl_mvm_umac_scan_cfg_channels_v7`、WRDD）与 OpenBSD iwx

## 上游与许可

- Wi-Fi 基础：上游 laobamac 的 AirportItlwm 2.4.0（macOS Tahoe）
- 更早源头：OpenIntelWireless/itlwm
- 依赖：acidanthera 的 Lilu 与 MacKernelSDK
- 许可：GPL-2.0，见 LICENSE
