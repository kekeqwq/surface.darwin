# 非苹果 ARM 上的 macOS：横向调研

**2026-12-19 截面。** 从 [sqlsec/Snapdragon-Hackintosh](https://github.com/sqlsec/Snapdragon-Hackintosh) 出发，检索英文、中文报道、GitHub PR/issue，再回查固定版 README、状态记录和关键源码。覆盖有可追溯工程资料的主要路线，不把搜索未命中写成“不存在”。未在本地复现任何端口。

## 阅读口径

- **源码**：配置、测试或实现可查；**构建**：有人报告产物生成；**作者实机**：维护者报告设备运行；**第三方实机**：另一个人提供测试过程和结果。不同机器、版本和分支的证据不能相加成一次完整验收。
- 分开看：谁接管 CPU、开机是否需要主机、根和 Data 实际在哪、是否有本地输入、谁在渲染、断电后写入还在不在、睡醒后是否正常、升级失败能不能独立恢复。没特别说明的项目均**未核实全部条件**。
- [UniXNU `devices.toml`](https://github.com/UniXNU/UniXNU/blob/e7b934c3bc393ad328243474311d2b9c2b9c2c79/devices.toml) 有 474 条记录；按 `os_profile` 统计只有 **12 条 macOS**，其余 234 iPadOS、55 iOS、1 iPhone、172 未填。`record_state` 是 216 available、61 invalid、25 missing、172 未填。索引有重复板型和格式不合的条目；不等于 474 台或 12 台跑通。该快照没有发现 Denali 的同款正式条目，不能据此否定树外 PR。

## 1. Snapdragon X：先看这些

| 平台和固定资料 | 最有力的证据 | 可迁移部分与限制 |
| --- | --- | --- |
| Surface Pro 11 Denali OLED，X1E80100，[PR #17](https://github.com/Snapintosh/Snapintosh/pull/17) | **作者实机**：有人值守独立 GUI、三星 NVMe 上可写 Data；提交分别报告过挂载和 `launchd` | 板包最接近，SAM、OLED、PCIe6a 最有价值。未见第二位实机复现，16 GiB、无主机连续冷启、全盘单系统及源码闭环未证。详见[专项审计](SP11-AUDIT.md)。 |
| Lenovo Yoga Slim 7x Gen 9 / YOGA Air 14s，83ED，X1E-78-100，[sqlsec](https://github.com/sqlsec/Snapdragon-Hackintosh/tree/5057ceb07ad04c1c72740349e64fd7367c243d57) | **多位第三方实机**：原厂 Insyde UEFI、EL1 XNU、内置 NVMe 桌面；32 GB 样机，12 核、Adreno X1-85、内屏、输入、无线等。维护者标记睡眠未验 | 与本机同 Hamoa、同 GPU，最值得对照整机工程。公开流程保留别的 OS，临时选启动项；不是 Surface 安装套件。 |
| 同款 Yoga，[ccmd16](https://github.com/ccmd16/UniXNU-yoga-slim7x/blob/2ad5ffd9a88fc9cc5e6eb3a124ef29a65edeb5f5/porting.toml) | **作者实机**：`26C5035r`，4 KiB EL1，USB 根路径，十二核在线、timer/IPI 位图；快照 2208 中 WindowServer 提交 1039 次却遭显示验证拒绝 | 与 SP11 相近的框架，取 Hamoa 多簇、外置根、日志及 ABI 测试。快照中的“提交帧”不等于实际扫描输出，其显示项仍留未验限制。 |
| 同款 Yoga，[zjpyb 的核心 PR #388](https://github.com/UniXNU/UniXNU/pull/388#issuecomment-7857059083) | 12 月 19 日补记：18 日持久 Data 两次开机，CPU 和 GPU 桌面各一次，无 panic；32 GB 机约 19 GB 在窗口外 | 对窗口外页采用按地址同步的实机参照，不据此批准本机使用所有页。PR 当时未合并。 |
| ThinkPad T14s Gen 6，X1E-78-100，[jiachao2020](https://github.com/jiachao2020/t14s-hackintosh/blob/ad8726ee6d3af874d44480d5ae8f319da9ffbc88/README.md) | **作者实机**：移植自 Yoga，报原厂 UEFI、NVMe、Metal、键鼠、Wi-Fi、USB、视频、电池与温控；音频、EC 等不全 | 同 SoC 换板仍需重做电源、输入、屏幕。报告 NVMe 5 s 超时后完成队列错位、APFS 同步失败和关机卡住，还有偶发登录黑屏；转成故障测试。 |
| Dell Latitude 7455，X1E-80-100，[haol666](https://github.com/haol666/UniXNU-latitude-7455/blob/dc3acb43c27f25022a681c5d2a21a01e3b1db4f2/README.md) | **同零售芯片的构建线索**：作者称 CI 已打包 USB ESP，但仍征集真机信息 | 借鉴板型拆分和 CI 检查，不能列为同款 CPU 已启动 macOS 的独立案例。 |
| ASUS X1407QA，Purwa X1-26-100，[FlintyLemming](https://github.com/FlintyLemming/snapdragon-hackintosh-x1/blob/dd9b4883db5daeeb1cca388e1916c3fab2fa7e8d/docs/zh-CN/porting-x1407qa.md) | Linux 实测清单和宿主测试，原始 EFI 图与 PAC 仍有待验证项 | 借鉴单独板型、先 EFI 后驱动和外置验证。GPU 是 X1-45，不能复制内存、频率或 GPIO。 |
| ASUS Zenbook A16，X2E-96-100，[官方 Snapintosh 树](https://github.com/Snapintosh/Snapintosh/blob/940eeb95ba637528dc45ba098e6b8091163dd489/README.md)及 [SP11 #16](https://github.com/Snapintosh/Snapintosh/pull/16) | 作者报告实际 GPU 桌面，但存在项目自己的 EL2 monitor；SP11 还经 USB-C 主机引导 | 可读硬件差异与图形测试，**不进入交付链**。不要将 X2-90 当 X1-85，或把“无需 Linux 宿主”理解成没有额外监控器。 |

### sqlsec 到底实现了什么

[架构](https://github.com/sqlsec/Snapdragon-Hackintosh/blob/5057ceb07ad04c1c72740349e64fd7367c243d57/docs/en/architecture.md)描述原厂 UEFI 保留 Gunyah，`UniXNU.efi → DarwinBoot.efi → 修改的 xnu-12377 → IOKit 驱动 → launchd → WindowServer`。运行时不要求 Linux 做宿主。**构建用过 VM、源码来自名带 VM 的仓库、最终运行在 VM 里是三个不同问题。**

- [安装文档](https://github.com/sqlsec/Snapdragon-Hackintosh/blob/5057ceb07ad04c1c72740349e64fd7367c243d57/docs/en/install.md#L116-L134)明确在 Apple Silicon Mac 用 Tart 制备系统盘，Linux 构建部分内核和工具。还用 Mac 构建图形插件、音频 HAL、视频服务。仅允许 NixOS 验证并不表示已选择或执行这条制盘流程。
- 目标是 macOS 27.3 `26C60`；默认 `legacy` 混用 27.2 `26B123` 驱动，另有同版和控制组。这不是 SP11 的 `26C5035r`。`26C62` 用户报告也要分开。不得把不同 build 的预链接清单、驱动 ABI、系统卷和用户态插件拼起来用。
- 文档要求约 100 GB 未分配空间、Linux 侧约 60 GB 构建空间。内盘是相邻 APFS + 501 MiB iSC（500 MiB 容器、1 MiB 日志），通过 BootNext 或手选启动，保留原 BootOrder。可借鉴备份、离机保存、范围校验；**不是本项目最终分区图，也不说明已验证全盘无人值守开机**。
- 实机旁证：[内存窗口 #4](https://github.com/sqlsec/Snapdragon-Hackintosh/issues/4)、[16 GiB #9](https://github.com/sqlsec/Snapdragon-Hackintosh/issues/9)的两次 EFI 采图与 13.5 GiB 实际申请、[26C62 问题 #15](https://github.com/sqlsec/Snapdragon-Hackintosh/issues/15)、[图形回归 PR #20](https://github.com/sqlsec/Snapdragon-Hackintosh/pull/20)、[ELAN 触控板 #23](https://github.com/sqlsec/Snapdragon-Hackintosh/issues/23)明说已到桌面。#9 **只证明内存实验**。早期[构建输入 #2](https://github.com/sqlsec/Snapdragon-Hackintosh/issues/2)已关闭，不能据旧 issue 认定当前仍缺同一文件。

**阅读顺序**（相对上述 sqlsec 固定树）：

| 文件 | 要抽取的问题，不是直接执行的指令 |
| --- | --- |
| `tools/board-info.py`、`tools/stage1-kernel/build_x1e_adt.py` | 哪些值来自平台、哪些来自机器实例？怎样检查 CPU、GIC、PSCI、内存窗口，哪些必须由 Denali 提供？ |
| `patches/efi/`、`patches/xnu-x1e/series` | EBS 前后如何区分失败阶段？窗口、页表、次核、计时有哪些前置假设？ |
| `tools/stage1-kc/native-nvme/X1ENVMeBlock.cpp` | 盘上授权范围、扇区语义、Flush、超时、日志环和关机。日志本身也是写入，探测版本不能继承。 |
| `tools/stage1-kc/native-display/`、`native-gpu/`、`tools/stage4-native-metal/` | CPU 合成与 GPU 呈现如何分别证明？帧完成、色域、GMU、SMMU 与缓存一致性怎么测？ |
| `tools/stage1-kc/verify_stage1_kc.py`、`verify_26c60.py` | 从最终产物反向核对组件版本与依赖，而非只看编译成功。 |

## 2. 平板比不少 PC 更值得借鉴

**如果只选三类方法：一加的启动回退、小米的耐久验收、联想的显示和恢复。** 这些机器通常借安卓启动链或额外板级 UEFI，使用 UFS 和 DSI；不能直接移植分区布局、面板时序、PMIC 存储位置或固件调用。

| 项目 | 达到的阶段（作者实机，除非另注） | 最值得转用 / 不能高估 |
| --- | --- | --- |
| [一加 Pad 2 Pro，SM8750，0.13.1 代码](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/9cf8c02e3e55944c7bd1beb09182308bb33dbba2/README.en.md) | 27.3 `26C62`，内部 UFS、APFS 系统与 Data、可切换系统，Adreno 830 经 Turnip 加速，120 Hz、键盘盖、笔、触屏、无线、音频、温控、部分相机/视频 | [架构](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/9cf8c02e3e55944c7bd1beb09182308bb33dbba2/docs/ARCHITECTURE.en.md)把试启动、桌面健康标志和前一版回退分开。只支持电源键唤醒，部分坞/输入设备热插拔可能导致复位。制备阶段用过 Linux 辅助 VM。 |
| [小新 Pad Pro GT TB710FU，SM8650Q-AB](https://github.com/limingerf/UniXNU-tb710fu/blob/5a625d4c1cc9386825e62d662f7f6206852756d2/STATUS.md) | `26C5035r`，内置 UFS APFS、持久 Data、Adreno 750 NativeMetal、四路直扫、60/120/144 Hz、触摸、温控、USB 与待机 | [验收范围](https://github.com/limingerf/UniXNU-tb710fu/blob/5a625d4c1cc9386825e62d662f7f6206852756d2/README.md)把 PL202 的一次睡醒、约 22 s Wi-Fi 恢复和 20/20 网关包，与更新脚本仍待实机区分。一次成功不是长稳。 |
| [小米 Pad 8 Pro，SM8750](https://github.com/lenzhang/UniXNU-xiaomipad8pro/blob/db63836ae7da5cd70731462f93905010d8fcd364/README.md) | 内置启动选择器、`26C5035r`，Adreno 830 Metal→Vulkan/Turnip，键鼠触摸、无线、视频，记录两台机器 | 报重启后约 101.5 Hz、p50 8.3 ms，但另有睡眠约 2 s 自醒、GPU 长稳待验；README 明说参考内核集合来自私有树。看[持久启动](https://github.com/lenzhang/UniXNU-xiaomipad8pro/blob/db63836ae7da5cd70731462f93905010d8fcd364/docs/persistent-boot.md)与[耐久测试设计](https://github.com/lenzhang/UniXNU-xiaomipad8pro/blob/db63836ae7da5cd70731462f93905010d8fcd364/docs/tools/durability.md)，不要把测试规范当通过报告。 |
| [小米 Pad 6S Pro，SM8550，mccding 分支](https://github.com/mccding/UniXNU-xiaomipad6spro/blob/242116d15b6a59a606b51a2c4f05ef2c7b4d0ddd/docs/STATUS.md) | 报三系统冷启、SHNGROOT v2 + APFS Data、Linux 构建、Adreno 740。某些环境下插电关机会再启动，多轮睡眠有回到 fastboot 问题 | **与 SP11 源存储格式特别接近**，适合研究根对象、Data 和冷启。不是同名 `UniXNU-sheng` 默认 profile 已验证 macOS 的证据，更不能用 UFS 驱动替代 NVMe。 |
| [一加 Pad Pro，SM8650，caihong](https://github.com/breezeczz/UniXNU-caihong/blob/d6e55af82d1837190fa1b8ce22e22ba328f6c66d/README.md) | 27.3 原生 **16 KiB** 页，Adreno 750 NativeMetal、双 DSI、调频、温度、TDM 音频 | 看图层生命周期和带宽管理，不能把 16 KiB 页或 AW88261 功放移植到 4 KiB + WSA884x。 |
| [一加 Pad 4，iceland](https://github.com/mzakamin-hub/UniXNU-iceland/blob/a059578f57184e72fe992dbdf2b254c8130eb44b/README.md) | SM8850，作者报内盘与 Linux 双启动、27.3、独立 GPU 用户态产物 | 借鉴把已测内核、存储、启动配置、GPU addon 各自固定；双启动不等于单系统。 |
| [小米 Pad 7，SM7675](https://github.com/iOSNJBrepo/macOS-uke/blob/eaa695ace7e58308512126e25f4b256292a78c51/README.md) | 26.5 `25F71` 全量根、Adreno 732、WindowServer GPU 合成、持久 shader cache，作者提到热重启偶发挂起 | 冷启、热启、着色器缓存分别测。未密封系统卷不具有原厂同等安全性；名叫 `VM` 的 APFS 卷本身不代表使用虚拟机。 |
| [Galaxy Tab S8 Wi-Fi，SM8450](https://github.com/Jakjjeong/UniXNU-gts8wifi/blob/61fc5800ab343ad02a863445f16d7fd04456113b/README.md) | 作者报 Finder、Safari、输入、USB、无线、GPU | 性能受频点限制，能进桌面与可长期安全提频两回事；无通用 ROM。 |

### 三个应写入本项目测试的经验

1. **健康标志不能在进入内核时就写成功。** 一加方案在 WindowServer 未启动时有 180 秒看门狗，连续两次未确认后退回上一载荷，再失败停在菜单。可借健康确认与有限次数退回的设计，不借它的 PMIC SDAM、复位机制和启动分区。Surface 应再检查实际画面、输入和 Data。
2. **待机不是“睡眠函数返回了”。** 一加[更新日志](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/9cf8c02e3e55944c7bd1beb09182308bb33dbba2/CHANGELOG.en.md#L266-L268)写六次 60 s、CX 关闭 98–99%；[电源约定](https://github.com/yzddmr6/onepluspad-2pro-macos/blob/9cf8c02e3e55944c7bd1beb09182308bb33dbba2/drivers/common/include/Sm8750PowerContract.h)按设备界定睡前释放和醒后恢复。借测试方法，不换算成 SP11 整夜功耗。看其历史[黑屏](https://github.com/yzddmr6/onepluspad-2pro-macos/issues/181)与[合盖充电](https://github.com/yzddmr6/onepluspad-2pro-macos/issues/257)回归，注意旧版问题不等于当前必现。
3. **把“写成功”和“持久”分级。** 小米方案分离 RAM、只读与专用测试区，区分普通写、同步、屏障、完整同步；将确认写入序号和下一次独立启动的读回关联。正常重启、直接复位和真正掉电不是同一试验。只借方法，严禁对现用盘做异常断电试验。

## 3. 其他 ARM：同样是桌面，架构可能完全不同

| 实例 | 证据与取舍 |
| --- | --- |
| [联发科天玑 8300 / TB375FC](https://github.com/liimagination/UniXNU-tb375fc/blob/ade69035117733ee7903b7c8c0283b107d523efe/porting.toml) | 报 8 核桌面、SPI 触控、UFS 局部持久化、SwiftShader 缓存、双 DSI。Mali-G615 的 MCU 响应不等于硬件桌面合成；后续驱动、音频和睡醒仍列计划。 |
| [Tensor G3 / Pixel 8a](https://github.com/Rubanoxd/macos-pixel8a/blob/0e717e1be0ca528c4559b4439cf00fc46dad6dff/README.md) | 作者报 RAM 启动 26.5，Mali-G715 经 metal2vulkan 和 PanVK 合成。可研究非 Adreno 的 IO 映射与呈现，不证明无主机内盘启动。 |
| [Raspberry Pi 5 / ProjectMalum](https://github.com/Cam396/ProjectMalum/blob/95b707df77cd5c90db615802240a8638c295c26b/README.md) | [Jeff Geerling 独立试用](https://www.jeffgeerling.com/blog/2026/macos-27-on-raspberry-pi-5/)当时只有约 1–2 fps，文章也提到后续优化。项目自述有约 8 KiB EL2 stub 截获 WFI/PSCI 等，即使称 stage-2 关闭，也不是本项目要求的启动链。 |
| [Pi 5 / CM5 / 500+ 的 pectin](https://github.com/Cosmo/pectin/blob/3c57ff219238cadf153f8fd35af6b37692048cc3/docs/status.md) | USB 与 NVMe 分机型记录，Metal 场景及 CPU 结果对照很有用；[USB 启动的部分状态不持久](https://github.com/Cosmo/pectin/blob/3c57ff219238cadf153f8fd35af6b37692048cc3/docs/apple-usb.md)。[EL2 源码](https://github.com/Cosmo/pectin/blob/3c57ff219238cadf153f8fd35af6b37692048cc3/kernel/shim/el2.c#L1-L3)明确称 guest 并可临时启用 stage-2，排除交付。 |
| RK3588：[Orange Pi 5 Plus](https://github.com/Hange777/UniXNU-opi5plus/blob/ecd0df26eb747d8bc9df0306c799c919beb744a9/README.md)、[EVB10](https://github.com/Ken-u/UniXNU-evb10/blob/8ae5c74f52aff52adab778561c7e6dac9d31dc78/README.md) | 这两个固定版本的主体是 **iPadOS 17.7.11**。可借鉴 UEFI、GIC、USB 输入、Mali、分层维护，不能用它们证明完整 macOS。 |
| [华为擎云 W515Y](https://kunagisa.moe/2026/09/14/finding-treasuries-mac-os-on-wahway-qingyun-w515y/)、[DroidVM](https://github.com/Droid-VM/macOS-DroidVM/tree/68afa90f8a39b41d1dfbfc30572a0a3b71986007) | KVM 或虚拟板、crosvm 路线，只能当虚拟化背景。借用构建工具不必然让另一个项目的最终系统变为 VM。 |
| [iDroid 路线的 Pi](https://github.com/yrlmz14/MacOS-on-Raspberry-Pi/blob/3ca124e9c4be802692a1f314edb1091ef157a396/README.md)、[xnulinux](https://github.com/AFK-surf/xnulinux/blob/e5dd545f0ff7456d614d237709841d855dbf0a63/README.md) | 前者在 Linux 进程里跑用户态，后者把 XNU 嵌到 Linux 模块里。即使原生执行 ARM 指令、无需传统 VM，仍靠 Linux 管理资源，不合格。 |

## 4. 可复用的组件，按接口而不是产品名称选

- **图形分两条路径验证。** [NativeMetal](https://github.com/UniXNU/NativeMetal/tree/82c2454f2289ec37954a408a5d9f8cbb690046c2) 主线针对 740/750，AIR → NIR → IR3，再由命令后端提交；[Adreno740](https://github.com/UniXNU/Adreno740/tree/0bd6c5e4528833401bd635224862c3f111587866) 是内核端。Yoga 对 X1-85 另有适配。不要以用户态插件名称推断后端：部分平板走 metal2vulkan → Turnip，另一些不借 Vulkan。对同一画面分别核查渲染设备、提交完成和最终显示。
- **呈现与渲染分开。** [GopFramebuffer](https://github.com/UniXNU/GopFramebuffer/tree/8bb92fc1e1704e56be1f21cc49e606846bc11f9b) 可对照帧缓冲和交帧；支持其他板子的 UBWC 不等于本机 eDP 扫描链可直接切换。先保留可回到的软件呈现方案。
- **无线区分通用协议和板级资源。** [Ath12kWifi](https://github.com/UniXNU/Ath12kWifi/tree/b5c542ab11c9341020e7ce4a008fe51d8c6d308c) 面向 WCN7850，但 PCIe4 的供电、IRQ、DMA、校准、蓝牙共用电源及唤醒顺序仍属于 Denali。上述版本用于对照，不与 SP11 老版锁定输入混用。

## 5. 总体判断

公开工作已经越过“能否跑第一条内核指令”，部分机器也越过“能否独立进桌面”。但本次没有找到同时证明 **Denali 16 GiB、可干净重建、原厂 UEFI 默认冷启、全盘单系统、可靠写回、稳定图形和输入、整夜待机、可升级且可恢复** 的实例。首版应先交付本机可重复独立使用的最小系统；音频、深睡与苹果服务绝不能靠其他机型的成功打勾。
