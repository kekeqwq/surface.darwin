# Denali 本机证据与移植差异

截至 2026-12-19。**实机**指本机运行 NixOS 时的只读观测；**历史**指本机此前的 NixOS 验收或固定源码；**作者**指移植作者报告，未在本机复现。本文无序列号、密钥、个人标识、网络配置、原始日志或磁盘内容。地址只用于核对硬件描述，不能作为写寄存器的依据。

**2026-12-20 续测：**[R0 记录](R0.md)和[实机宿主结果](evidence/surface-host.txt)。Linux 启动日志与实时 DT 复核了 CPU0–11 的亲和编号：`(cluster << 16) | (core << 8)`，3 簇 × 4 核，与 SP11 板包一致。实时 Linux 看不到原厂 EFI 应用的可分配内存图；候选中断区无已观测命中，不构成占用许可。后续单核候选须明确禁用 SPI IPI 和 self IPI。

## 1. 这台机器是哪一款

| 项目 | 本机实测 | 对方案的影响 |
| --- | --- | --- |
| 型号 | `Microsoft Surface Pro, 11th Edition`，SKU `Surface_Pro_11th_Edition_2076`；启动型号明确为 OLED；历史板型 `microsoft,denali-oled`，非 5G | 不是 Pro X、Duo 2、LCD 或 5G。2076 单独不足以判屏型。 |
| SoC | 固件 CPU 字符串 `Snapdragon(R) X 12-core X1E80100 @ 3.40 GHz`，SoC ID 555，rev 2.1，Hamoa，Oryon | 与微软 OLED 规格相符，按 X Elite X1E-80-100 对照。Yoga 常见 X1E-78-100 是同平台而非同一零售型号。 |
| 拓扑 | 0–11 在线；调频域 0–3 / 4–7 / 8–11，各策略最大值 3,417,600 kHz；MIDR `0x512f0011` ×4、`0x511f0011` ×8 | 不能假定 12 个 MIDR 相同，也不能用调频域代替 MPIDR。逐核核对 Aff1/Aff2 和次核入口。 |
| 内存 | DMI/udev：17,179,869,184 B，即 **16 GiB**，类型字段 `LPDDR5`，配置 8448 MT/s；Linux `MemTotal` 15,817,464 KiB | 类型字段照录，不拿营销后缀推时序。物理容量、内核可见总量、EFI 可分配连续区、XNU 引导映射是四个量。 |
| 启动 | Microsoft EFI v2.7，64 位，固件 `175.449.235`；`SecureBoot` 状态字节 0；Linux `All CPU(s) started at EL1`，PSCI v1.1，DT method `smc`，架构虚拟计时器 19.20 MHz | 状态只说明本次启动，未修改固件。SMC 与计时器名字都不能判断有没有来宾。 |
| Linux | Gen 55，`7.4.0-rc4-Surface`，AArch64，4 KiB 页，48 位 VA；`CONFIG_ARM64_PTR_AUTH=y` 但命令行有 `arm64.nopauth` | 缺少 `paca/pacg` 不是硬件不支持的证据。Darwin 的 arm64e/PAC、4 KiB 用户映射和 47 位 VA 需单独验证，不更改日用参数。 |
| 虚拟化 | `CONFIG_VIRTUALIZATION` 未开启，无 `/dev/kvm` | 当前不能直接用 KVM。即使换内核也不保证 EL2 可用；验证可用普通用户态单测或按需软件模拟。 |

来源：[微软 SKU 表](https://learn.microsoft.com/en-us/surface/surface-system-sku-reference)、[Surface Pro 规格 PDF](https://news.microsoft.com/wp-content/uploads/prod/sites/691/2024/06/Surface-Pro-Fact-Sheet.pdf)、[固定版 Linux OLED DTS](https://github.com/torvalds/linux/blob/b6a9fa34ce4187cb69d3c588a4bbffc31ce5db8f/arch/arm64/boot/dts/qcom/x1e80100-microsoft-denali-oled.dts)。实机取自 DMI 型号和处理器描述、内存设备属性、soc0、CPU identification/cpufreq、EFI 平台及 SecureBoot 状态、本次启动的限定内核消息和选定配置项。没有读取客户文件、密钥或卷内数据。

## 2. 本机最重要的三个差异

### 内存窗口：14 GiB 是 Linux 地址范围，不是可申请容量

`/proc/iomem` 的高位 System RAM 为 `0x880000000–0xbffffffff`（闭区间），即 `[0x880000000, 0xc00000000)`，长度 `0x380000000` = 14 GiB。另有低位碎片。Linux 的 CPU0 LPI pending table 就落在高位段内；这是 **Linux 自己** 的分配实例，不是要永久保留该页的 EFI 指令。

- [SP11 board.toml](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/board.toml#L94-L105)的注释使用 `[0x880000000, 0x1000000000)`，长 30 GiB；实际请求 `0x180000000` 即 **6 GiB**。不能把注释里的上界、另一提交的 16 GiB 页表覆盖能力或 PR #16 的 27 GiB 来宾内存当成本机可用量。
- [Yoga 16 GiB 记录 #9](https://github.com/sqlsec/Snapdragon-Hackintosh/issues/9)与本机高位边界相合，描述 13.5 GiB 的窗口预算。那是另一台机器；本机尚未从目标 EFI 应用测量 `EfiConventionalMemory`，不能承诺 13.5 GiB。
- **2026-12-21 实验**：[P1](evidence/p1.json)在 Mac 宿主用 148 个合成情形检验申请和释放。固定内核基址要求 2 MiB 对齐点后再偏移 16 KiB；只看 6 GiB 整段可能误判。通用固件上仅独立模拟版申请并释放了 256 MiB。Denali 版因 CPU 不符未申请，返回后观察到模拟固件私有闪存写命令。均非原厂实测。
- 第一次只在成功分配、无洞且排除了固件保留区、运行时页、GOP、加载器、页表、ADT、内核和其他载荷之后采用保守窗口。若不满足，返回固件并报告最大可用段，不扩大到未授权内存。引导后再评估如何接管窗口之外的页。

### 中断：不要照抄另一条启动链的 IPI 范围

| 证据 | 实际含义 |
| --- | --- |
| 本次启动 `GICv3: 988 SPIs implemented`、`0 Extended SPIs`；CPU0 redistributor `0x17080000`，DirectLPI | [Linux 计算式](https://github.com/torvalds/linux/blob/b6a9fa34ce4187cb69d3c588a4bbffc31ce5db8f/drivers/irqchip/irq-gic-v3.c#L87)及[打印处](https://github.com/torvalds/linux/blob/b6a9fa34ce4187cb69d3c588a4bbffc31ce5db8f/drivers/irqchip/irq-gic-v3.c#L2009)为 `min(总线数,1020)−32`，Linux 视角普通 SPI INTID 为 32–1019。不是说这些编号都空闲。 |
| [SP11 头文件](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/include/sp11_hw_map.h#L57-L61)与 `test-sp11-unixnu-hwmap.c` | 作者称 `GICD_TYPER=0xf87f051e`，对应最高 INTID 991，选 960–971。这与本机 Linux 视角不同。不能据此断言有一方测错，固件和入口环境可能不同。 |
| SP11 清单、板型注释及 [Yoga 12 核补丁](https://github.com/ccmd16/UniXNU-yoga-slim7x/blob/4ded231bec36f94cf84aaa1f95eeaf047a9baa9a/patches/armcpu/hamoa-12-cpu.patch) | 1008–1019。旧 ArmCpu 本身只有 8 槽，单改头文件常量不等于修改实际收发 IPI 的代码。 |
| [ArmCpu 新版](https://github.com/UniXNU/ArmCpu/blob/1e2da72667d1ec681a15838639f84db534a30a9f/ArmCpu.cpp#L207-L209) | 16 槽，1004–1019；不能仅因支持 12 核就直接替换。 |

Linux DT 与 PR 的 GICD `0x17000000`、GICR `0x17080000`、stride `0x40000`、ITS `0x17040000` 对得上。但 PR DTS 把 ITS 标成 disabled，当前 Linux 有 LPI 表，NVMe/WLAN 的 `msi_irqs` 分别有 13/16 项。某一时刻 IRQ 表未出现候选 INTID，不证明它们可分配；MSI 数量也不证明 XNU 的 ITS 实现可用。**先单核验证定时器，再确认目标环境可见的中断范围、保留者、SGI 可用性以及最终链接代码，最后才做跨簇 IPI。** 区别 DT 的 SPI 相对编号、GIC INTID 和操作系统分配的 IRQ 号。

### 盘型匹配，分区完全不匹配

实机 Samsung `MZ9L41T0HBLB-00BMV-SAMSUNG`，**1,024,209,543,168 B**，逻辑/物理块均 512 B，GPT。只读取块设备元数据，未扫描卷内文件。

| 当前分区 | 起始 LBA（512 B） | 容量（B） | 角色 |
| --- | ---: | ---: | --- |
| 1 | 2,048 | 932,184,064 | 889 MiB FAT32 ESP，现有日用与回退启动文件 |
| 2 | 1,822,720 | 1,023,275,958,272 | LUKS2 → ZFS 系统与数据，保留独立恢复口令及 FIDO2 恢复路径 |

这不是待安装的空盘。**没有 GPT #5/#6，没有可按 Yoga 教程直接分出的空闲区。** ZFS 内部剩余空间不等于 GPT 未分配空间，不能把在线缩容链当作计划，更不能把作者的编号改成 2。SP11 源码里两种存储服务的写入下限不同，见[专项审计](SP11-AUDIT.md)。

## 3. 原厂固件与“原生”的边界

[Qualcomm X Elite 启动架构](https://www.qualcomm.com/developer/blog/2024/05/upstreaming-linux-kernel-support-for-the-snapdragon-x-elite)、[SP11 Linux 实测讨论](https://lists.openwall.net/linux-kernel/2026/10/18/851)、[Yoga 架构说明](https://github.com/sqlsec/Snapdragon-Hackintosh/blob/5057ceb07ad04c1c72740349e64fd7367c243d57/docs/en/architecture.md)及 SP11 代码均支持这个工作假设：原厂链中 Gunyah 可驻留 EL2，普通 OS 在 EL1。Linux `hamoa.dtsi` 还把 PCIe SMMU 标为 `reserved`，注释为 Gunyah 控制。**这是架构背景，不是本机 EFI 程序或 XNU 的运行记录。**

本机现在只证实 Linux 报告所有 CPU 从 EL1 启动；没有测到 DarwinBoot 入口级别、XNU 的 stage-2 状态或固件具体虚拟化策略。将来须同时记录 EFI 入口、加载器交接、XNU 接管、常驻组件清单、设备所有权和实际根盘。区分原厂系统分区与另建的来宾，若依赖后者则不满足首版。不得用 `systemd-detect-virt`、CPU 占用、虚拟计时器名称、没有 `/dev/kvm` 或没有日志字符串来证明无 hypervisor。不为追求 EL2 更换固件。

## 4. 板级对照表

以下“本机”栏也包括此前验收和固定设备树；**不是 Darwin 的已用驱动列表**。Linux FDT 可作拓扑来源，不能作为 DarwinBoot 要求的 Apple Device Tree（ADT）原样传入。

| 子系统 | 本机 NixOS / 板级事实 | 可借鉴的代码及首版边界 |
| --- | --- | --- |
| PCIe 与 DMA | NVMe `0006:01:00.0` `144d:a80b`，PCIe6a `1bf8000`，PHY `1bfc000`，Gen4 ×4；Wi-Fi `0004:01:00.0` `17cb:1107`，PCIe4 `1c08000`，PHY `1c0e000` | Linux 把 `0x70000000`/`0x7c000000` 一带拆为 DBI、ELBI、ATU、配置窗，PR 以 2 MiB ECAM 建模。验证固件留下的映射，不假设冷启动后相同。区分 ITS DeviceID、SMMU StreamID、IOVA 与物理地址。保留 PERST#、供电、链路与复位次序。 |
| SMMU | APPS `0x15000000`、Adreno `0x03da0000`、固件保留的 PCIe `0x15400000` 是不同单元 | 从 CPU 能寻址不能推出设备能 DMA。先记录所有者、地址宽度、缓存一致性和失效顺序，任何未知映射不得直接接管。 |
| OLED | Samsung ATNA30DW01 系列，历史 SDC4195，内屏 `mdss_dp3` / `0x0aea0000`，2880×1920，120 Hz，2×；DPCD 12 位亮度 0–4095 | PR 报 DPU 9.2 `INTF_5`/`CTL_0` 与动态 boot IOVA。先保留固件 GOP 模式，核对 stride、像素格式、可见区和 EBS 后扫描，不写死帧缓冲地址。之后才测背光、120 Hz、熄屏复亮、HDR。 |
| GPU | Adreno X1-85 `0x43050c01`，GMU、固件、内存压缩和时钟有平台依赖 | 首屏不等于 Metal。先软件合成；比较 Yoga NativeMetal 与 PR 的 Turnip/AdrenoMetal 路径，分开测命令完成、正确像素、实际显示、帧时间、故障恢复和温度。保留 GMU 停机与资源释放次序。 |
| SAM / Type Cover | GENI UART2 `0xb88000`，4 Mbaud，DT SPI 584，独立唤醒线 TLMM 91；历史 KIP HID `09D3/09AE/09B0/09AF`，键盘可反折/拆装 | 优先复用 SP11 `sam-frame.c`、`sam-hid-parse.c`、`sam-mt2.c` 的协议模型。先键盘、按键释放和基本指针，再多指手势、热插拔、电池。不要拿 UART2 当控制台，不用 Yoga I²C 键盘代替。 |
| 触屏 / 笔 / 盖子 | 原生 G6 `mshw0485-touch` 经 SPI，独立于 SAM 触控板；笔 `045E:0C83`；盖子是 `gpio-keys` 的 `SW_LID`，不是 SAM 的平板模式 | 后置。保留面板就绪后再恢复、冷启动初始化、有限重试、断开和防重复触控原则。盖上熄屏、锁屏和睡眠是三个测试。 |
| 两个 Type-C | 上口 SS1：`a800000`，DP-2 `ae98000`，PHY `fda000`；下口 SS0：`a600000`，DP-1 `ae90000`，PHY `fd5000`。PS8830、SMB2360、PMIC GLINK，部分供电共用 | PR 的 IOPower 父子关系与 xHCI 多中断源可参考。分别验上/下口、USB2/3、存储、拔插、DP 和供电角色。固件能读 U 盘不保证 EBS 后 XNU 能用它作根盘。不热拔带系统或数据的坞。 |
| 无线 | WCN7850 Wi-Fi 走 PCIe4；蓝牙走 UART14 `0xa98000`，最高 3.2 Mbaud，共用 PMU，部分供电与音频关联 | 首版可离线。分开验板级固件、DMA 地址宽度、MSI、关联、实际数据和冷启重连。蓝牙不是第二条日志口。不能拿 Yoga 的校准、身份和供电值。 |
| 温控 / 电量 | 四组 TSENS，TM 从 `0x0c271000`、SROT 从 `0x0c222000` 起，步长 `0x1000`；Gen 55 加上 8 个 PMIC 告警区后共 59 个热区。SAM BAT1 与 Qualcomm 两路计量 | PR 把 SROT 放在 TM 前，Linux DT 次序相反，按功能核对。温度有效位、单位、过期和降载先于提频。只读电量/外电；不写充电阈值，ACK 不等于生效。 |
| 音频 | ADSP AudioReach + SoundWire WSA884x，FullIO v19c，既有立体声和 MicArray 短时双工记录 | Yoga 的 HAL/传输只能作接口参考。首版内放保持静音；未有本机校准、VI/CPS 反馈、静音读回、PA 时序与故障保护前不点功放。麦克风另需同意。 |
| 待机 | 已有 Linux `deep`，但 Gen 55 带上口 DP-2 的一次约 9 h 离电测试读表窗均值 **1.824 W**，不是裸机指标，更不是 macOS 数据 | 先可靠关机和重启，再做睡眠。短时 CX 驻留不能替代整夜 Wh；按裸机、带坞和外屏分组，记录唤醒源、复亮、输入、存储及无线。 |
| 多媒体和其他 | Iris 固件路径已知，未等于解码验收；SSC/传感器、CAMSS/相机、CDSP/NPU、TPM 均有独立边界 | 后置。不要把 DSP 能启动、镜头型号线索、TPM 或随机数服务等同于可用的媒体栈、Secure Enclave 或设备安全能力。 |

### Type Cover：本机报告布局不同于板包样本

2026-12-20 以非 root 身份只读核对 Linux 已缓存的[静态描述符](evidence/cover.json)、SAM 节点和驱动标识。没有打开 evdev、hidraw、UART 或读取实际键鼠事件。

| 设备 | 实际输入布局（长度含 Report ID） | 与板包差异 |
| --- | --- | --- |
| `045E:09AE`，IID 1，hid-generic，描述符 288 B | `01` 为 24 B：modifier 后有 22 个键槽；`03` 为 3 B 消费者键 | `0C8B` 样本解码器最多读前 10 键，漏掉第 22 槽。合成适配先扫描并去重，超过桥接的 6 键能力时保留原状态，避免假释放。 |
| `045E:09AF`，IID 3，hid-multitouch，描述符 697 B | `02` 为 4 B 相对鼠标；`04` 为 30 B，5 槽并列，坐标上限 1924×1049，scan/count/button 在字节 26/28/29 | 不是 `0C8D` 样本的 `81` 双槽混合模式。未见输入 `81` 或 Feature `84`、`85`，不能照发原板包模式命令。 |

[独立实验](R0.md)只验证了合成帧、相对指针和内核客户端；`045E:09C0` 是桥接设备自报身份。Linux 静态布局不能证明 SAM 线上请求号、触点是否紧排在前 count 槽、协商方式、反折或真实断开时序。

### PCIe6a 接管：三道门未闭合

1. **身份和资源**：板包把 PCIe6a 配置空间当作 2 MiB ECAM；Linux 用独立窗口，不能证明 EFI 留下相同布局。[PCI 身份原型](evidence/pci-identity-host.json)只查已发布 `EFI_PCI_IO_PROTOCOL` 的 segment/BDF 和限定配置头；验证根端口、下游总线和三星 NVMe，BAR 值只作为 PCI 总线地址，不换算为 CPU 物理地址。不连接控制器、不做 BAR sizing、不发 NVMe 命令。Mu 的 `PciIoGetLocation()` 返回固件枚举结果，不验证 SMMU；原型用成对 `OpenProtocol(GET_PROTOCOL)` / `CloseProtocol`，会涉及固件句柄记账，不能说完全无副作用。原型已有[两份独立 ARM64 EFI 链接结果](evidence/pci-entry-build.json)，但尚未运行 EFI，也未取得实机数据。最近 SSH 重测返回 `Network is unreachable`，未改主机、网络、盘或启动变量。
2. **固件已交还**：参考 `sp11_nvme_probe_ecam()` 即使在上层所谓的只读流程也会改变电源态、内存解码和 bus master；不能当作观测探针。它的 NVMe reset 后才创建新队列，而 root transport 未提供独立 stop/失败退权。固定 Mu 的 `NvmeShutdownAllControllers` 注册在 ResetNotification；这不能证明本机 EBS 通知会以相同方式关停。进入操作系统后仍须单独证明固件队列、控制器状态与中断归属，不写配置去猜测接管是否成功。
3. **DMA 地址与回收**：源代码用 `getPhysicalSegment(..., 0)` 提供队列地址。XNU 此调用可能通过系统 mapper，且不证明属于这个 PCIe 设备的地址域；`SP11_NVME_STREAM_ID_BASE` 只是常量，驱动未以它建立映射。[公开 DTS 对照](evidence/pcie-layout.json)确认 Linux 配置窗口是 1 MiB，另列 DBI/ELBI/ATU；PCIe6a 的 `dma-coherent` 不代表 IOVA 等于 PA，`msi-map` 不给出 SMMU StreamID。该 Linux SoC DTS 保留 PCIe SMMU，不能当作可编程设备。通用 TCG 排除页不覆盖设备 DMA。[合成回收模型](DESIGN.md#51-nvme-dma-缓冲区何时能释放)要求域、队列、停止、排空与失效分别有独立证据；不能用“不发 Write opcode”或控制器停止位代替。

[实机 PCI 元数据采集器](tools/surface_pci.py)只在显式 `--surface` 时使用严格 host-key 检查，以非 root 读取 Linux 已缓存的 BAR 资源、DMA mask、IOMMU 绑定和少量 DT 属性。不读 PCI `config`、`resourceN`、块设备、寄存器或启动变量，不保存真实设备地址。旧 SSH 别名不可达；经机主随后给出的地址完成两次实机采集，结果一致，第二次生成[脱敏证据](evidence/surface-pci-live.json)。实际 Denali OLED 当前为 AArch64 `7.4.0-rc4-Surface`、EL1；现有内核已提供 EFI、PCI、NVMe、DT、SMMU 和只读采集所需的 sysfs。Linux 绑定目标 NVMe，BAR0 为 16 KiB/64 位类型、DMA mask 64 位，独立 SMMU 在当前 DT 中为 `reserved`，端点没暴露 IOMMU link/group。均不是 EFI 或 DMA 所有权证据。

### P2 单次人工启动候选

`python3 -Bu tools/pci_entry.py --export-denali-manual` 根据[原构建证据](evidence/pci-entry-build.json)重新构建并核对两份 Denali PE，只将正式 Denali 版导出到 `build/p2-manual/DenaliP2.efi`，不会覆盖、输出 TCG 版或安装到任何 EFI 分区。文件为 5,120 B，SHA-256 `c67ef89b91e65b4e015e541f8e521dd2f41f5fdc9f2b0658916092987ecbf0bb`。它刻意不使用 `BOOTAA64.EFI`。

只有固件现有的一次性可信启动路径能够接受该应用时，才在现场人工运行并记录原始画面。不要改 Secure Boot、信任库、BootOrder/BootNext 或内盘 ESP 来让它运行；没有这样的路径则记为未运行。不要循环重试。依次记录 `DENALI-P2 ENTER`、恰一条 `P2 ...`、成功观察时紧随的一条 `P2 MSE/BME=… BAR=… PF=…`，以及 `DENALI-P2 DONE` 后确实返回固件界面。`CPU`、`MISSING` 等只是各自的返回结果，不能用来证明目标身份；缺少 `DONE`、没有返回或显示 `CLOSE` 不算完整成功。应用不调用 EBS 或变量服务，但不能据此承诺固件无副作用。即使观察成功，也没有 NVMe 读写或 DMA 接管资格。

### 专用外置 U 盘：一次性实体试验

另有 [`build/p2-usb/P2-DENALI-USB.zip`](build/p2-usb/P2-DENALI-USB.zip)，归档只含 `EFI/BOOT/BOOTAA64.EFI`，内容与非 fallback `DenaliP2.efi` 完全相同。这是**文件包而非镜像**，没有格式化或复制到任何介质。归档 SHA-256 为 `a0d1956d3dcd2f392a369fbfe398c2c08093cb7202b83072cc760815cbb59266`；可用 `python3 -Bu tools/pci_usb_payload.py` 本地复验。只将其解压到单独、已确认的 FAT32 U 盘根目录，绝不解压到内盘 ESP，也不覆盖已有介质的引导文件。

现场可用[微软的一次性 USB 启动](https://support.microsoft.com/en-us/surface/drivers-firmware/boot-surface-from-a-usb-device)：完全关机后插入该 U 盘，按住音量减，按下并松开电源，按微软说明继续按住音量减至启动提示。这不是长期修改启动顺序。提前拍摄本机屏幕，以免应用返回很快。若看到 P2 输出，只需记录 `ENTER`、结果（及可选 BAR 摘要）、`DONE` 和返回后画面；若没加载、被拒或没有正常返回，记录画面并停止，不更改固件设置，不反复试。该探针不是安装器，观察运行结果不授予内盘接管资格。

## 5. 回查 NixOS 时从哪里开始

固定参考为 [surface.nix `5a7a351`](https://github.com/kekeqwq/surface.nix/tree/5a7a35127b88fe00c3edcbc391102e8c257b1a5f)，实例配置查 `~/Repos/flakes/hosts/surface/`（本地调研时 HEAD `d074360764a2af2ed486ab2271fbe67a3dd871ca`，不等于已安装代）。原始 Linux 基线 `v7.4-rc4` / `b6a9fa34ce4187cb69d3c588a4bbffc31ce5db8f`，有项目补丁；已留存的 Gen 52/55 OLED DTB SHA-256 `587d1a856358e562c262141da016bcf0cf2d0bb1c01c1eee363b83065e08c379`。这是对照哈希，不是要求依赖旧机器上某个文件。

- 板型：`pkgs/surface-mainline.nix`、`pkgs/config-denali-mainline.aarch64`、`modules/denali/{boot,kernel,firmware}.nix`；内核 `arch/arm64/boot/dts/qcom/{hamoa.dtsi,hamoa-pmics.dtsi,x1-microsoft-denali.dtsi,x1e80100-microsoft-denali-oled.dts}`。以最终 DTB 而非单个未打补丁 DTS 为准。
- 屏幕和输入：`docs/{gpu-rendering-investigation,denali-oled-resume-candidate,denali-touch-retry,denali-pen}.md`，`modules/denali/native-touch.nix`；[G6 固定来源](https://github.com/geocausa/SP11X1e-touchscreen/tree/1cb0ce2b3cc95821433410081b6cbba634eddc41)。
- 电源、接口、无线：`docs/denali-{platform-qualification,battery-standby-next-round,usb-standby,ps883x,wifi-recovery}.md`，`pkgs/wifi-board.nix`。这次不改变 NixOS 待机实验，仍缺两次同条件 Gen 55 裸机长夜。
- 音频和媒体：`docs/{audio-protection-audit,fullio-audio-acceptance,denali-iris}.md`。私有 GPU、ADSP、Iris 固件来源查 `scripts/prepare-firmware.sh`，已测官方 MSI `26.094.41119.0`；Darwin 所需格式和许可另核，不从现有 UKI 拆包作为依赖。
- 恢复：`docs/local-live-build.md`、`scripts/inspect-efi-payload.py`、`scripts/install-ukis.py` 及实例 `storage.nix`、`cryptroot-attach.sh`。只读借鉴，不在两个现有仓库落 Darwin 改动。
