# Denali 硬件对等计划（自主探索）

目标：Denali（Surface Pro 11，X1E-80100）达到参考仓库
[sqlsec/Snapdragon-Hackintosh](https://github.com/sqlsec/Snapdragon-Hackintosh)
在 Yoga Slim 7x 上已证明的硬件支持水平。两机同 SoC，差异只在板级：
Denali 12 核 Oryon / 16 GiB / 2880×1920 OLED / Type Cover（SAM）/
三星 1 TB NVMe；Yoga 12 核 / 32 GiB / 2944×1840 OLED / 键盘触控板 /
WCN7850。**同芯片 = 同驱动族**，板级参数（面板、触点、NVMe 几何、
内存窗口）单独取证，驱动逻辑可对照移植。

实机列只依据 Surface 现场观测。当前仅在 Surface 验证，历史模拟记录保留供追溯。
桌面目标需要真实用户态与窗口系统可见。
每次启动分别记录该次内核版本、最后观测和未测范围。

## 1. 启动与内核基座（当前阻塞）

| 项目 | 参考 | Denali 现状 | 下一步 |
| --- | --- | --- | --- |
| UEFI → UniXNU → DarwinBoot → XNU EL1 | ✅ | 单核实机通过 EBS、`arm_vm_init` 和调度器早期启动。[AppleImage4 的 panic](evidence/denali-panic-reason-live.json) 指向缺少方法属性，补回后已见 [S111、绿绿红绿](evidence/denali-method-fix-live.json)，即原调用返回；旧 E014 不作反推 | [S048 实测](evidence/denali-cache-counts-live.json)确认返回 0、随后 v2 赋值、静态 2 和工程 1 个缓存加载成功，已从 OSKextRemoveKextBootstrap 返回。[两次](evidence/denali-lock-interval-live.json)[实机 S130](evidence/denali-protection-live.json)之后，沿用第二版的现场内核和 EFI，仅追加启动参数并改标题，[实机到 S049](evidence/denali-hint-live.json)，确认 machine_lockdown 返回。恢复全局缺省值后，[局部修正版](evidence/denali-text-hint-live.json)也到达 S049。[pre-match 实机 S137](evidence/denali-prematch-live.json)确认 POST 包装函数和 zalloc 调用返回。[断言位置](evidence/denali-hint-tcg.json)及[四区页表读数](evidence/denali-hint-walk-tcg.json)仅来自模拟。实机尚未证实 POST 用例执行、通用匹配、BSD 或用户态 |
| 12 核 3 簇 SMP、GIC、PSCI、DVFS/TSENS | ✅ | 首版全核 ADT 在 EFI 被拒，后来 12 槽 ArmCpu 仅完成离线链接和早期 VM 回归。CPU0+CPU1、CPU0+CPU4 ADT 仅宿主验收 | 先证驱动注册，再按同簇、跨簇、全核验收；当前不可部署双核/全核 |
| 8 GiB 内存窗口、48-bit 页表 | ✅ | 单核实机证实 6 GiB 窗口内 `arm_vm_init` 返回（[现场记录](evidence/denali-vm-step25-live.json)） | 保持原窗口和分配边界不变 |
| 根设备工作循环 | 实机已创建 | [S140](evidence/denali-root-loop-live.json) 确认工作循环，[S146](evidence/denali-match-map-live.json) 确认根注册和平台匹配函数返回 | 后续确认子设备匹配和 BSD |
| 单核 ArmCpu 首次 GIC 访问 | 映射成功 | [IMG_0294](evidence/denali-gic-id-live.json) 的 PIDR2 版本为 3，[IMG_0301](evidence/denali-match-map-live.json) 确认 `mapGic` 返回成功 | 另行验证 IRQ 投递 |
| IRQ 交付、定时器 | ✅ | [实机单核 GIC 类型读取](evidence/denali-gic-field-live.json)确认 CPU0/CPU1 redistributor 地址；[实机 IMASK](evidence/denali-timer-imask-live.json)屏蔽后 64 次读取仍挂起；[独立 DWELL 启动](evidence/denali-timer-dwell-live.json)跨至少 8 ms 的 8 次读取均挂起，恢复核对通过，未开放 IRQ | [本机 ROUTE](evidence/denali-timer-route-live.json)确认 GTDT 虚拟中断 27，PPI27 属 Group 1、挂起、非激活，单独使能和组转发均关；[分组模拟](evidence/denali-timer-group-tcg.json)不能确定实机挂起来源。[PAIR 实机](evidence/denali-timer-pair-live.json)（[部署回执](evidence/denali-timer-pair-usb.json)）：本次 EBS 首次调用即成功，CTL=1→5，CVAL 净增加 22,564,173 ticks；排除仅跨越原比较值，未确认写入方或 PPI 状态。[CADENCE 实机](evidence/denali-timer-cadence-live.json)（[模拟](evidence/denali-timer-cadence-tcg.json)、[59 文件回验](evidence/denali-timer-cadence-usb.json)）：交接前六次增量为 192,023/192,022 交替，同次 EBS 两端净增 23,143,472 ticks，无法只靠这两种增量相加得到。[TRACK 实机](evidence/denali-timer-track-live.json)（[模拟](evidence/denali-timer-track-tcg.json)、[63 文件回验](evidence/denali-timer-track-usb.json)）：1.65 秒内 165 次变化均在 192,021–192,024 ticks，仍不能靠其简单累加解释同次退出净增量 21,986,492。[PERIOD 实机](evidence/denali-timer-period-live.json)（[模拟](evidence/denali-timer-period-tcg.json)、[67 文件回验](evidence/denali-timer-period-usb.json)）：两次 DXE 报告均为 10 ms，符合参考窗口的相对偏移约束；同次退出净增 22,757,305 ticks 仍不能由参考步长简单累加。不能证明改期。[SOURCE 实机](evidence/denali-timer-source-live.json)（[模拟](evidence/denali-timer-source-tcg.json)、[71 文件回验](evidence/denali-timer-source-usb.json)）：v1 getter、v2 定位均未成功，交接前使能未知；交接后仍仅 PPI27 挂起，禁用且未激活。[STATUS 实机](evidence/denali-timer-status-live.json)（[模拟](evidence/denali-timer-status-tcg.json)、[首次卸载遭拒](evidence/denali-timer-status-readiness.json)后[重新接入并回验 75 文件](evidence/denali-timer-status-usb.json)）：v1 六次 EFI_UNSUPPORTED，v2 定位 EFI_NOT_FOUND。交接前使能仍未知，交接后读数与 ROUTE、SOURCE 一致。[ICC 实机](evidence/denali-timer-icc-live.json)（[模拟](evidence/denali-timer-icc-tcg.json)、[79 文件回验](evidence/denali-timer-icc-usb.json)）：PPI27 优先级 0、PMR=0xf8、RPR=0xff、IGRPEN1=0；第六项范围本地同步异常，HPPIR1 未获得有效值。[SYNDROME 实机](evidence/denali-timer-syndrome-live.json)（[模拟](evidence/denali-timer-syndrome-tcg.json)、[83 文件回验](evidence/denali-timer-syndrome-usb.json)）：偏移 0x40 指向读取 HPPIR1，ESR 低 32 位 0x02000000，EC=0；不确定根因，不推断 IAR 可用性。[BPR 实机](evidence/denali-timer-bpr-live.json)（[模拟](evidence/denali-timer-bpr-tcg.json)、[87 文件回验](evidence/denali-timer-bpr-usb.json)）：同为第六项 +0x40、EC=0，此版对应 BPR1 读取。两次结果不能证明寄存器选择或位置是唯一原因。[ECHO 实机](evidence/denali-timer-echo-live.json)（[模拟](evidence/denali-timer-echo-tcg.json)、[91 文件回验](evidence/denali-timer-echo-usb.json)）：仅改探针页一个字节，第六项同址读 CTLR 到 x3 成功。首读低 21 位 0x88400，两次低三位均 0；不能推断全值相等或解释先前异常。[IIDR 实机](evidence/denali-timer-iidr-live.json)（[模拟与双构建](evidence/denali-timer-iidr-tcg.json)、[95 文件回验](evidence/denali-timer-iidr-usb.json)）：分发器、CPU0 再分发器各自读到 0x47000070，精确匹配 Qualcomm Gunyah 的虚拟 GIC 标识，不能确定物理型号、具体版本或前述异常根因。IRQ 投递和双向 IPI 分开验收，不解锁次核 |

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

**次核唤醒链（XNU 12377，静态核对）**：`ml_processor_register` → `processor_boot` → `processor_dostartup` → `cpu_start` → `PE_cpu_start_internal` → `ArmCpu::startCPU` → PSCI `CPU_ON` → `start_cpu` → `arm_init_cpu`。固件返回、次核执行、timer IRQ 和 IPI 回执分别报告，不用任一事件代替另一个。离线双核合同要求启动自 IPI（`armcpu-self-ipi=1`），由 XNU 原 handler 清除 `SIGPdisabled`；自 IPI 不算跨核往返。QEMU 正负对照见 [自 IPI 证据](evidence/denali-smp-self-ipi.json)与[同簇双核独立回执](evidence/denali-smp-same-cluster-irq-tcg.json)。后者分别证实 timer、自 SGI、请求 SGI 和返回 SGI，并做了四项缺失对照；virt 的 affinity/PSCI 与 Denali 不同，不解锁实机双核。[C2 XNU 双核追踪](evidence/denali-smp-c2-entry-tcg.json)另以同一 fileset 的单核对照验证了 XNU 次核注册调用链、CPU_ON 请求和 `arm_init_cpu` 入口；该入口追踪未验证注册返回值或调度状态。[C2 XNU 中断追踪](evidence/denali-smp-c2-irq-tcg.json)随后复现了次核 `processor_up` 入口、PPI27、自 SGI 与两个方向各自的 SGI0 确认/EOI；被动双向记录仍不等于关联的请求／应答。[C2 XNU 主动往返](evidence/denali-smp-c2-xcall-tcg.json)用原生 `cpu_immediate_xcall` 两次复现 CPU0→CPU1→CPU0 同令牌回执；同构建关闭回复后，两次均只收到请求并超时。该证据仍限于 QEMU。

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
| NVMe + APFS 读写 | ✅ | [SSD01](evidence/denali-ssd-gpt-live.json) 确认主备 GPT，[SSD02/03](evidence/denali-ssd-file-live.json) 证实内置 ESP 写入、刷新和回读，[SSD04](evidence/denali-ssd-xnu-live.json) 证实 XNU 可访问 BAR0 | 核对 DMA 地址、队列交接，再由 XNU 独立读写测试文件 |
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
