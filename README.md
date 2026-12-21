# Surface Pro 11 原生 macOS：可行性与首版计划

**2026-12-21｜非 5G Denali OLED，X1E-80-100，16 GiB，三星 1 TB。** 机主自用的 XNU 研究分支。已在 Mac 上构建 ARM64 EFI、arm64e XNU 和内核集合。单核 QEMU TCG 经 UniXNU → DarwinBoot → XNU，在[三卷只读模拟盘](evidence/triad-tcg.json)上按 UUID 选中了真实 OS 并挂成根卷。挂载设备与已验证的块提供者一致，但**文件系统根认证返回 `EAUTH=80`，启动在这里被拒绝**。只改动 App 校验表的最后一位，三个卷就全部撤回，未发布设备。**未进入用户空间，未在 Surface 上启动，没有安装器。** Surface 最近只读核验为 NixOS Gen 55。

[系统卷](evidence/OS-volume.json)和 [App、SystemOS](evidence/cryptex.json) 的 4,263,936 个原始块已在宿主验证。OS 的[恢复清单比对](evidence/OS-canonical.json)覆盖 523,781 个目录项和 254,306 个外部文件流，2,038,430 条摘要全部匹配；根目录三项时间不同。OS 仍是未封印的恢复输入，没有快照或卷组。两个辅助卷另有 477,728 条文件哈希通过。独立模拟实验分别读出了 SystemOS 的 dyld 主缓存及 JavaScriptCore plist，并在新进程中读回了正常卸载前写入合成 APFS Data 的文件。尚未把三卷、持久 Data 和用户空间联成正式启动链。

[启动编译与目录核对](evidence/boot-layout.json)确认三个卷的 UUID 正确，内核有 union、firmlink、bindfs 支持，但把它们接入启动的调用未编入。OS 和 SystemOS 有 30 对同路径普通文件，7 对内容不同，包括 3 个 `libsystem_*` 动态库。**选对卷还要选对查找顺序。** 这是宿主内存模型，不是真正的联合挂载。

[单核 EFI 交接](evidence/span-tcg.json)已完成正式采集、独立重放和第二次新跑：三种模拟配置经过 EBS 到达 XNU 根搜索，坏 ADT 在 EBS 前被拒绝并回到无倒计时的 UniXNU 菜单。逐页核对内存排除和静态回收；不是 Surface 的 6 GiB 申请、DMA 或根挂载证据。

**[本轮实测与复跑入口](R0.md)** · [依赖差异表](evidence/r0.tsv) · [任务状态](TODO.md)。已备缓存时用 `bash tools/check.sh --tcg` 复核；加 `--iig-port` 包含独立头文件和 IOKit 编译检查。两者都不访问 Surface。

## 先说结论

**内核和模拟根挂载已经验证，[构建与执行证据](evidence/xnu.json)不能据此放行抹盘。** 不必从零写整个内核和驱动。同款 Surface 已有[作者报告的内置盘独立桌面](https://github.com/Snapintosh/Snapintosh/pull/17)，甚至 NVMe 的型号字符串都与本机一致。但没找到第二台同配置的独立复现；公开默认配置仍是早期控制台，**不是**作者声称的那套桌面配置。现盘不作安装目标；正式迁移时由机主清表重建 GPT，单系统用全盘，不保留原 LUKS/ZFS。

最有用的组合是：

1. **主线候选：**用 [UniXNU](https://github.com/UniXNU/UniXNU) 的源码 XNU、DarwinBoot 和 [SP11 专用分支](https://github.com/sa3eedo12/Snapintosh/tree/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11)还原同款板子的最小启动链。先回答“能不能从干净源码生成同一套东西”。
2. **同平台对照：**[sqlsec 的 Yoga Slim 7x](https://github.com/sqlsec/Snapdragon-Hackintosh/tree/5057ceb07ad04c1c72740349e64fd7367c243d57)有多位用户的实机记录，优先借鉴 X1E 内存、PCIe、图形与内置盘工程。不要把 Yoga 的内核、分区、输入和 32 GB 参数整套移过来。
3. **质量对照：**一加平板看启动失败回退和电源管理，小新平板看原生 Metal 和恢复，小米平板看写入持久性测试，树莓派看实际帧率和不同存储路径。没有一个案例可以替这台机器做验收。

## 什么算首版

目标启动链：**关机 → 原厂 Surface UEFI → 内置 ESP 上的 ARM64 EFI 加载器 → 本机 XNU → 内置 NVMe 上的 macOS 系统和可写 Data → 本地登录、可操作桌面**。全盘由这一套系统及其必要引导、恢复空间使用，不保留 Windows/Linux 日常启动依赖。允许拔掉的救援介质和同一系统的上一版引导文件，不需要 Mac、网络、外接系统盘或启动代理在场。

- **按机主最新要求，验证阶段可以用当前 Surface NixOS 做虚拟化测试**，但不是必须，也不算原生成果。目前没有 `/dev/kvm`。先用宿主单元测试，必要时只模拟通用 ARM64 固件交接和假盘；不为此改日用内核。外置盘原生启动也只是中间里程碑。
- 最终不接受 Linux/KVM、QEMU、HLE、额外常驻 EL2 监控器、每次用 USB 主机送内核或把虚拟机镜像当作原生安装证明。原厂固件很可能保留 Gunyah；这与人为另起虚拟机不同，但也不能宣称“整个机器不存在 hypervisor”。若要求连原厂 EL2 都不得存在，目前没有证据表明原厂 UEFI 能同时满足。详见[本机边界](DENALI.md)。
- **许可与技术分开判断。** [Apple macOS Golden Gate 许可](https://www.apple.com/legal/sla/docs/macOSGoldenGate.pdf)第 2B(iii)、2J 条的普通许可不允许在 Surface 上安装或运行完整 macOS，虚拟化也不是例外。[开源 XNU](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/APPLE_LICENSE)不包含完整 macOS 的使用权。没有适用授权时，限于许可允许的开源组件、通用 EFI、模拟数据与设计研究；下面的完整系统目标是技术评估，不表示已获授权。

## 首版能走多远

| 范围 | 预计结果与主要不确定性 |
| --- | --- |
| **已复核** | 原树先缺 `hamoa-oryon-smp.patch`，再缺 `macos-4k-stack-alignment.patch`。临时补齐后 145 个补丁顺序通过；候选工具链导出了 18 个 DriverKit 头文件。Mac / Surface 宿主测试通过。P0 只观察；[P1 内存探针](evidence/p1.json)的独立模拟版实际申请并释放 256 MiB，Denali 版拒绝模拟 CPU。均返回通用固件，未实机启动，6 GiB 仍未实测。 |
| **当前** | 1,092 条正式编译记录、15 份 fileset。[只读 GPT](evidence/nvme-tcg.json)、[只读合成根](evidence/block-tcg.json)和[可写合成 Data](evidence/data-tcg.json)分开运行；[隔离 GOP](evidence/display-tcg.json)分两次验证真实 Presenter 帧传输和 Legacy Display 注册；[板级存储归档](evidence/storage-runtime.json)和[GUI/HID 组合](evidence/gui-abi.json)已静态验证，均含写路径，禁止启动。[APFS 选卷](evidence/apfs-tcg.json)与[跨启动持久化](evidence/commit-tcg.json)只在 TCG 通过。[App 全表与三卷布局](evidence/volumes.json)、[App 只读挂载](evidence/app-tcg.json)和[SystemOS 文件校验及坏表拒绝](evidence/system-tcg.json)均不证明系统根认证。[双卷根选择](evidence/pair-tcg.json)和[恢复副作用对照](evidence/guard-tcg.json)验证了拒绝路径；测试 CPU 停驻不代表实机可安全停机。按[本机 Type Cover 描述符](evidence/cover.json)生成的合成输入，已有 [37 份报告到达私有内核客户端](evidence/hid-tcg.json)，还不是实机键鼠。仍缺合格的系统根、实机 PCIe/DMA、持久性和桌面。原版 ArmCpu 只有 8 槽；12 槽补件仍用 INTID 1008 起的 SPI，归属未明，先不启用。 |
| **第一个原生里程碑，不是首版** | 用外置实验介质从原厂 UEFI 到 GOP 阶段码、单核运行、计时和中断；再到多核、NVMe 只读辨认、键盘和本地输出。不假设有可用调试串口。 |
| **首版最低交付，难度高** | 在许可和技术条件成立后，内置盘单系统，连续冷启动可登录，OLED 稳定显示、Type Cover 键盘及触控板基本可用、文件跨启动保留、安全关机重启、基础电量和温度保护。机主明确无需恢复旧 NixOS，也无需先验独立救援盘。允许先用固件模式和软件合成，前提是桌面确实能操作。 |
| **争取但不拿来阻塞基础启动** | 12 核、可用内存扩大、亮度控制、USB 主机、Wi-Fi、Adreno 硬件合成。若软件桌面不可交互，图形加速将变成首版前置条件。 |
| **不承诺首版** | 120 Hz 持续流畅、触屏/笔、扬声器与麦克风、蓝牙、外显、全天候待机唤醒、相机、NPU、苹果服务、FileVault、系统原地升级。未经验证不存放敏感数据，不按日用替代机评价。 |

没有可信的工期依据。最大未知是**从公开源码复现完整启动配置，以及建立不会误写、能恢复的系统盘**，不是这颗处理器能否执行 AArch64 指令。若卡在控制台、外置桌面或只能挂载 Data，按实际阶段记录，不降低首版标准。

## 新会话入口

在 `~/Repos/surface.darwin/` 开新会话，依次读：

- [TODO.md](TODO.md)：下一步、每一步要留下的证据、什么时候必须停。
- [R0.md](R0.md)：A1 实际失败点、补件与装配证据、A2/A3 复查方法和未完成项。
- [DENALI.md](DENALI.md)：本机只读观测、NixOS 经验、与公开板级假设的差异。
- [SP11-AUDIT.md](SP11-AUDIT.md)：同款两个项目的区别、固定版本、缺失输入、存储与启动链审计。
- [ARM-PORTS.md](ARM-PORTS.md)：各 ARM 平台的成果、可借鉴部分与反例。
- [DESIGN.md](DESIGN.md)：候选架构、验证隔离、磁盘迁移、恢复、升级和验收方案。

续做从 **A3：系统卷和 Data 挂载、根认证条件、输入及实机接管前置检查** 开始，已通过的 A1/A2 按记录复查。机主已允许在线测试（含必要的免密 sudo），仅在确需本人配合时联系，例如重启后手动解锁或需要现场介质操作。测试机无需恢复旧系统；当前仍缺启动和控制器资格，不以清盘代替验证。
