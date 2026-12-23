# 新机成功案例增量调研与复用方案

截面：2026-12-23。方法：回查本仓 README/TODO/DESIGN/SP11-AUDIT/ARM-PORTS/HARDWARE-PARITY 与 evidence，再用 GitHub API 核对上游当日提交。口径同 ARM-PORTS：源码 ≠ 构建 ≠ 作者实机 ≠ 第三方实机；不同 build/分支证据不相加。

## 1. 增量结论（相对 12-19 截面）

| 机器/项目 | 增量 | 证据等级 |
|---|---|---|
| Surface Pro 11（同款，X1E-80-100）Snapintosh PR #17 `06f7c2e` | 仍 open、24 commits、**0 review、0 issue comment**，12-13 提交后无新提交。作者报 27.3 `26C5035r`、EL1 4 KiB、独立 NVMe 持久 Data、120 Hz OLED、SAM、Wi-Fi、双 USB-C；音频/相机/睡眠明确 out of scope | 作者实机，**无独立复现** |
| Lenovo Yoga Slim 7x 83ED（X1E-78-100）sqlsec `fb2a5dc` | 12-20 合并 PR 25/27/28/30/34/35/44/45/46；12-21~22 Metal 并行 AIR→IR3、USB4/Thunderbolt 4 驱动、4K60 DP handoff、Wi-Fi 恢复。仍 32 GiB 样机、27.3 `26C60`、约 100 GiB、Mac(Tart)+Linux 制盘、保留双启动；睡眠未验 | 多位第三方实机，**最成熟整机工程** |
| UniXNU 主线 `6a8a3639`（12-23） | ADT 额外节点、device: 脚本路径、ArmDTPlatform bump；`26C60` 默认关 Spotlight 等 | 框架层活跃，**非 Denali 结论** |
| 一加 Pad 2 Pro SM8750 `26C62` | 公开安装器、持久 UFS、健康标志+180 s 看门狗+两次失败退上一版、NativeMetal 实验 119–120 fps（issue #432） | 作者实机，**启动/回退方法最完整** |
| 小米 Pad 8 Pro / 小新 TB710FU / T14s | 持久 Data、Adreno 750/830 NativeMetal、Metal→Vulkan/Turnip；但私有内核树、睡眠 2 s 自醒、NVMe 5 s 超时后队列错位（T14s） | 作者实机，各有未验项 |
| 树莓派 5 / RK3588 / Pixel | EL2 stub、1–2 fps、iPadOS 17.7 主体 | **架构反例**，不进交付链 |

**一句话：**“能否跑第一条内核指令”已普遍解决；“原厂 UEFI 默认冷启 + 内置盘单系统 + 干净重建 + 16 GiB + 可靠写回 + 睡眠”仍无人同时证明。本仓已越过单核 EBS 与 `arm_vm_init` 返回（`denali-vm-step25-live`，`random-seed` 全零已修），当前实机卡点在 AppleImage4 模块调用（`S107/E004`），模拟卡点在真 OS 根 `EAUTH=80`、APFS 挂载 `ENOTEMPTY`、SMP 未实机。

## 2. 可复用 / 不可复用

### 直接复用（接口层，约框架+SoC 逻辑）

- UniXNU + DarwinBoot 链、profile/patch-series、ADT 生成与反解、宿主 ASan/UBSan freestanding core 先行（SP11、Yoga、一加同法）。
- Hamoa 逻辑：12 核三簇拓扑、PSCI、GIC、19.2 MHz 时基、SMMU/IOVA 规划、PCIe6a D3hot/EBS 后关闭、WCN7850 Ath12k、Adreno X1-85 GMU/DCVS 与 cpufreq 0.806–3.42 GHz 区间。
- 驱动族：`X1ENVMeBlock`（授权范围/Flush/超时/日志环）、`NativeMetal`/`Adreno740`（AIR→NIR→IR3→PM4）、`GopFramebuffer`、SAM 帧/MT2 转换。
- 方法：健康标志不能在进内核即写成功；写成功/同步/屏障/掉电读回分级；渲染提交 ≠ 扫描输出；次核 timer 与 IPI 分开验收。

### 必须 Denali 实测（板级参数）

面板 2880×1920 eDP INTF_5 时序、Type Cover UART2 触点、NVMe 几何与 GPT 门槛（≥5 vs 根传输 ≥6）、16 GiB 内存窗口与洞、INTID 归属（1008 起 SPI 未明）、PMIC/SPMI、19.2 MHz 换算。Yoga 的 2944×1840、32 GiB ADT、iSC 布局不可套用。

### 不可复用（换盘/换 build 即失效）

Yoga APFS+iSC 501 MiB 分区图、SP11 SHNGROOT v2（GPT #6、SourceStorage/RamBlock/VerifiedRoot）、平板 UFS/DSI/PMIC SDAM；`26C60` 与 `26C5035r` 的预链接清单/驱动 ABI/系统卷；任何“下载即用”默认 ESP（SP11 默认是 1 核菜单，`root_policies/data=false`）。

## 3. 卡点对照

| 卡点 | 本仓 | 别人怎么过/还卡 |
|---|---|---|
| 根认证 `EAUTH=80`、未封印恢复根 | 三卷只读模拟选对卷、provider 匹配仍拒绝；union/firmlink 调用未编入 | 普遍靠未封印根或主机侧 SourceStorage 发布；Yoga 用相邻 APFS+iSC；一加用 UFS 持久 Data。**无人证明封印+联合挂载** |
| SMP/次核 | 12 槽仅离线链接；自 IPI 合同已建，timer/IPI 无实机回执 | Yoga 靠 Hamoa 三簇补丁+32 GiB；ccmd16 12 核在线但 WindowServer 提交 1039 次遭显示验证拒绝 |
| DMA 所有权（EBS 后） | 宿主模型齐，实机 PCI 枚举已证，接管未证 | sqlsec/T14s：EBS 后 PCIe6a D3hot、超时队列错位；一加：PMIC 复位后热插拔复位 |
| 显示 | GOP 标记已证，DPU 未做 | Yoga DPU+NativeMetal 成熟；平板 DSI 直扫易；SP11 OLED 需 GOP→DPU scanout |
| 内存窗口 | 6 GiB 实机已证，16 GiB 未实测；`random-seed` 全零坑（TCG 有真种子故全过） | Yoga 16 GiB 仅内存实验；zjpyb 窗口外页按地址同步 |
| 启动回退/睡眠 | 设计已有，实机未验 | 一加健康标志+看门狗最完整；Yoga/小米睡眠未验或 2 s 自醒；T14s 偶发登录黑屏 |

## 4. 别人是怎么启动起来的（通用路径）

1. **先主机辅助、后脱线**：Q1N1/EL2 monitor 经 USB-C Mac 跳板到 EL1 `bsd_autoconf`，或 Android/固件启动链送入，再逐步去掉主机；sqlsec 用 Mac Tart 制盘、Linux 编内核，运行时才无主机。
2. **保留双启动**：BootNext/手选、APFS+iSC 邻接，失败不毁原系统；单系统全盘无人值守是最后一步。
3. **单核→同簇→跨簇**，每核独立 timer/IPI 回执；先 GOP/软件合成，再 DPU/GPU scanout。
4. **存储先只读辨认**（GPT/CRC/几何/写围栏），再限定窗口写，最后跨启动读回分级（正常重启/复位/掉电分开）。
5. **健康确认才切默认**：桌面+输入+Data 三确认，连续两次失败退上一版，再失败停菜单。

## 5. 本仓方案（建议顺序）

- **P0 锁定输入**：固定 PR#17 `06f7c2e`、sqlsec `fb2a5dc`、UniXNU `6a8a3639` 三套，不取 HEAD；复核两份缺失补丁与 `hamoa-12-cpu.patch` 接入点。
- **P1 实机 VM 复测**：`random-seed` 修复版 U 盘只读回验后复测七白一绿；若进 `S107/E004`，先定位 AppleImage4 模块调用返回，再谈 SMP。
- **P2 SMP 小步**：CPU0+同簇 CPU1，timer 与双向 IPI 分开回执；不写 INTID 1008 起 SPI，不一次上 12 核。
- **P3 根与存储（模拟先行）**：TCG 复现 `EAUTH=80` 并逐项变异签名/表/选择器；并行在 TCG 对比 SHNGROOT 与 APFS+iSC 两种发布，实机只做只读接管→GPT#6 写围栏→跨启动读回。
- **P4 显示/输入**：GOP→DPU scanout 模拟→实机标记；SAM 键鼠实机标记；NativeMetal X1-85 最后（ABI/提交/扫描输出三证）。
- **P5 交付门槛**：健康标志+A/B 回退；连续 5 次冷启+3 次重启、离线登录、写入读回、正常关机。未过不抹盘、不称首版。

优先级理由：P1/P3 是当前唯一已定位的实机/模拟断点；P2/P4 依赖 P1 的 VM 与 P3 的根；P5 是别人（尤其一加）已验证的方法，成本最低、收益最大。
