# Denali 硬件对等计划（自主探索）

目标：Denali（Surface Pro 11，X1E-80100）达到参考仓库
[sqlsec/Snapdragon-Hackintosh](https://github.com/sqlsec/Snapdragon-Hackintosh)
在 Yoga Slim 7x 上已证明的硬件支持水平。两机同 SoC，差异只在板级：
Denali 12 核 Oryon / 16 GiB / 2880×1920 OLED / Type Cover（SAM）/
三星 1 TB NVMe；Yoga 12 核 / 32 GiB / 2944×1840 OLED / 键盘触控板 /
WCN7850。**同芯片 = 同驱动族**，板级参数（面板、触点、NVMe 几何、
内存窗口）单独取证，驱动逻辑可对照移植。

证据分级：`模拟`（TCG/宿主）→ `实机`（Denali 现场标记）→ `桌面`
（用户态/窗口系统可见）。下表「模拟先行」表示先在 TCG/宿主做完，
再把实机标记计入 TODO；实机试验暂停期间只做模拟与静态工作。

## 1. 启动与内核基座（当前阻塞）

| 项目 | 参考 | Denali 现状 | 下一步（模拟先行） |
| --- | --- | --- | --- |
| UEFI → UniXNU → DarwinBoot → XNU(EL1, Gunyah EL2) | ✅ | EBS 实机已证；VM 内部失败 | 定位 `arm_vm_init` 首段 |
| 12 核 3 簇 SMP、GIC、PSCI、DVFS/TSENS | ✅ | BCM2837 `MAX_CPUS 12`/3 簇与 `HAS_CLUSTER` 补丁已在树中；12 核 ADT（`qcom,oryon`、PSCI `smc`、GIC `intc`）宿主校验并部署（`evidence/denali-full-adt.json`、`usb_full_cpus`）；次核唤醒链已静态核对：`ml_processor_register` → `processor_boot` → `processor_dostartup` → `cpu_start` → `PE_cpu_start_internal` → `ArmCpu::startCPU`（读 `/psci` `method=smc`，PSCI `CPU_ON` SMC64 `0xc4000003`）→ 复位向量 `start_cpu` → `arm_init_cpu`（step 8）；step 8/10 标记待实机 | 实机确认 step 8/10；之后 DVFS/TSENS |
| 8 GiB 内存窗口、48-bit 页表 | ✅ | 6 GiB 窗口；窄表已 TCG 证 | `arm_vm_init` 排除表/映射首段：用 Denali 几何在 TCG 复现，逐行加标记 |
| IRQ 交付、定时器 | ✅ | 未验证 | 定时器 IRQ 单独标记（不依赖 VM 完成） |

**今晚实机结论**（[denali-vm-split-live.json](evidence/denali-vm-split-live.json)）：
左白一绿 = 只到 `arm_vm_init` 调用前。根因已定位并修复：Denali ADT
`random-seed` 全零 → `early_random` panic（[denali-vm-seed-fix.json](evidence/denali-vm-seed-fix.json)）。

**下一窗口静态分析（种子修复后，尚未实测）**：
`arm_vm_prot_init` 的 `chosen/memory-map` 与 TrustCache 区间在 Denali ADT
中存在（全零 paddr，未锁定 DT 时跳过）；`arm_vm_physmap_init` 的
`physmap_end` 断言按 6 GiB 窗口推算成立；`arm_vm_init` 尾部的
TTBR 切换与返回检查依赖 `invalid_ttep` 已写入。实机复测若只到
第 2–4 白，优先查 `prot_init`/`physmap_init` 内的 `assert`；
若到第 5 白停住，查 TTBR 切换与 `invalid_ttep` 写入；
若到第 6 白，查返回后的 TTBR1/分配边界检查。

**VM 之后的下一批标记（待复测通过后）**：`arm_init` 尾部依次为
`PE_init_platform(TRUE)` → `cpu_init()` → `cpu_timebase_init(FALSE)`
→ `machine_startup(args)` → `begin_multiprocessor`（PSCI 唤核）。
下一版应在 `machine_startup` 入口（单核、定时器已初始化）与
`begin_multiprocessor` 入口各加一个屏幕标记，区分「单核启动」与
「多核唤醒」；`cpu_config_correct` panic 与 `wfe_timeout_init` 段
为 Denali 12 核/PSCI 的首个真实考验。

**次核唤醒链（XNU 12377，无 `begin_multiprocessor`）**：`machine_startup`
→ `processor_register` → `processor_boot`（`machine_routines.c:1828`，
非 `USE_APPLEARMSMP` 时直接启动）→ 复位向量 `start_cpu`（`start.s`）→
`arm_init_cpu`。step 8 标记 `arm_init_cpu` 入口即证明 PSCI 唤醒成功；
若 step 7 到达但 step 8 不到，查 `processor_boot`/`start_cpu` 段。

**step 7 已就位（`machine_startup` 入口，`machine_routines.c` 独立 TU）**：
同 TU 内插桩会被 IPA 折叠（step 6 已求值后 step 7 被推导为真/假），
故放在独立 TU 并以外部调用保留。TCG 在 step 6 后于
`PE_init_platform`/`cpu_init` 段停滞（virt 平台限制），无法到达
`machine_startup`，故 TCG 门禁仍停在 step 6；step 7 仅在 Denali
实机上才有意义。实机若见 8 白即 `machine_startup` 入口到达。

## 2. 显示与图形

| 项目 | 参考 | Denali 现状 | 下一步 |
| --- | --- | --- | --- |
| 内置 OLED、90 Hz、高 DPI、背光/环境光 | ✅ | GOP 标记已证；DPU 驱动未做 | GOP 帧缓冲 → DPU scanout 模拟 → 实机标记 |
| Adreno X1-85 Metal、OpenCL、DVFS | ✅ | 未做 | 先 TCG/宿主 ABI 与 GMU 寄存器模型，再实机 |
| 外接 DP（USB-C）、单线触摸屏 | ✅ | 未做 | USB-C DP 枚举模拟 → 实机 |

## 3. 存储与输入

| 项目 | 参考 | Denali 现状 | 下一步 |
| --- | --- | --- | --- |
| NVMe + APFS 读写、写白名单 | ✅ | 只读实机证据；`EAUTH=80` 根认证未过 | 合格根 + 白名单模拟 → 实机只读 → 写入门槛 |
| 键盘/触控板/触屏 | ✅ | Type Cover 静态布局已证；SAM 未实机 | SAM 解码模拟 → 实机按键标记 |
| USB xHCI | ✅ | 未做 | xHCI 枚举模拟 → 实机外设 |

## 4. 无线、音频、相机

| 项目 | 参考 | Denali 现状 | 下一步 |
| --- | --- | --- | --- |
| Wi-Fi WCN7850（WPA2/3、AirDrop） | ✅ | 未做 | MHI/DMA 模型模拟 → 实机 |
| 蓝牙 | ✅ | 未做 | UART/H4 模拟 → 实机 |
| 扬声器/麦克风 | ✅ | 未做 | ADSP/SoundWire 模型 → 实机 |
| 前置相机 OV02C10 | ✅ | 未核机型 | 先核 Denali 相机型号，再定驱动 |

## 5. NPU / 媒体 / 电源（参考为「进行中」级别）

| 项目 | 参考 | Denali 现状 | 下一步 |
| --- | --- | --- | --- |
| Hexagon NPU（Live Text、Metal offload） | 🔧 | 未做 | CDSP/FastRPC 模型先行，桌面后置 |
| 4K H.264/HEVC/VP9/AV1 | ✅ | 未做 | VPU 寄存器模型 → 实机 |
| 电池/充电/热管理 | ✅ | 未做 | 电量计/I2C 模拟 → 实机 |
| Thunderbolt/USB4 隧道 | 🔧 | 未做 | Host Router 枚举模拟 → 实机 |
| 休眠唤醒、iPhone Mirroring/Sidecar | ⏳ | 未做 | 参考未验，Denali 后置 |

## 6. 顺序原则

1. 先打通 VM（§1）→ 桌面，再逐项硬件；不并行实机试验。
2. 每项先模拟验证（TCG/宿主），实机只做标记式验收，计入 TODO。
3. 板级差异（面板分辨率、Type Cover 触点、NVMe 几何、内存窗口）
   只用 Denali 实测值，禁止套用 Yoga 常数。
4. 写入类能力（NVMe 写、APFS）必须先有白名单/回滚模拟证据。
