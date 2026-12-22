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
| UEFI → UniXNU → DarwinBoot → XNU EL1 | ✅ | 单核实机通过 EBS、`arm_vm_init` 和调度器早期启动。最近 `S107 / E004` 未观察到 AppleImage4 模块调用返回；不据此定位指令或保护机制（[现场记录](evidence/denali-status-batch-live.json)） | 保留现有现场基线；需要能区分新结果的兼容性验证 |
| 12 核 3 簇 SMP、GIC、PSCI、DVFS/TSENS | ✅ | 首版全核 ADT 在 EFI 被拒，后来 12 槽 ArmCpu 仅完成离线链接和早期 VM 回归。CPU0+CPU1、CPU0+CPU4 ADT 仅宿主验收 | 先证驱动注册，再按同簇、跨簇、全核验收；当前不可部署双核/全核 |
| 8 GiB 内存窗口、48-bit 页表 | ✅ | 单核实机证实 6 GiB 窗口内 `arm_vm_init` 返回（[现场记录](evidence/denali-vm-step25-live.json)） | 保持原窗口和分配边界不变 |
| IRQ 交付、定时器 | ✅ | 预 BSD 主核短码已接线，仅宿主验证；次核 timer IRQ、被动 SGI0 均无实机回执 | 定时器和双向 IPI 分开验收；单次 SGI 不能算往返 |

**模拟边界**：固定 QEMU `virt` 的两个双核模型即使在 `cpu-map` 中显示两个簇，FDT `reg` 仍是 `0x0/0x1`，并非 Denali `0x0/0x100` 或 `0x0/0x10000`。`virtualization=on` 可将模拟 PSCI 从 HVC 改成 SMC，但不改变 CPU 亲和性或 GICR 布局；`PPI 27` 数值一致也不证明送达。见 [QEMU 拓扑证据](evidence/denali-smp-virt-topology.json)。主核短码候选的 QEMU 回归在驱动注册前停止，未运行短码或次核（[证据](evidence/denali-smp-screen-tcg.json)）。

**早期 VM 实机记录**（[denali-vm-split-live.json](evidence/denali-vm-split-live.json)）：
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

**次核唤醒链（XNU 12377，静态核对）**：`ml_processor_register` → `processor_boot` → `processor_dostartup` → `cpu_start` → `PE_cpu_start_internal` → `ArmCpu::startCPU` → PSCI `CPU_ON` → `start_cpu` → `arm_init_cpu`。固件返回、次核执行、timer IRQ 和 IPI 回执分别报告，不用任一事件代替另一个。离线双核合同要求启动自 IPI（`armcpu-self-ipi=1`），由 XNU 原 handler 清除 `SIGPdisabled`；自 IPI 不算跨核往返。QEMU 正负对照见 [自 IPI 证据](evidence/denali-smp-self-ipi.json)。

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
| NVMe + APFS 读写、写白名单 | ✅ | 实机只证 PCI 枚举，未证 NVMe 安全接管。XNU 在只读模拟 NVMe 上读完复合盘主备 GPT 和 APFS 首块（[证据](evidence/denali-install-nvme-composite-xnu-tcg.json)），未挂载；独立原根实验仍为 `EAUTH=80` | 验证只读卷发布与挂载，另证合格根及实机 DMA 所有权后再谈写入 |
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
