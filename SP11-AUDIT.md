# 同款 Surface 移植：公开代码能证明什么

**后续实测见 [R0.md](R0.md) 和 [依赖差异表](evidence/r0.tsv)。** 本文保留初次审计快照；其中“未执行”“静态确认”只描述初次调研，不代表当前进度。

快照 2026-12-19。以 GitHub PR 元数据、逐提交说明、固定树和源码为准。下文路径除特别注明外，均相对于 [sa3eedo12/Snapintosh `06f7c2e` 的 `unixnu/sp11/`](https://github.com/sa3eedo12/Snapintosh/tree/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11)。本次没有执行第三方脚本、离线套件、编译或开机。作者的 PASS 不是本项目的 PASS。

## 1. 两条不同的路，不能相互补证

| | [PR #16](https://github.com/Snapintosh/Snapintosh/pull/16) / [作者默认分支快照](https://github.com/sa3eedo12/Snapintosh/blob/e790417480279c8f948e0f0593a366434e731963/README.md) | [PR #17](https://github.com/Snapintosh/Snapintosh/pull/17) / `sa3eedo12-unixnu-sp11-port` |
| --- | --- | --- |
| 方案 | Snapintosh 路线，原版内核方向，额外 EL2 monitor、Q1N1、USB-C 接 Mac | 隔离的 UniXNU 移植，修改的开源 XNU，EL1、4 KiB、DarwinBoot；树中也含另外一条 Q1N1 调试路径 |
| 版本与证据 | macOS 27.0 `26A428`，作者报 6 核、交互桌面、GPU、30 分钟运行和另一次 27 GiB guest RAM | 27.3 `26C5035r` arm64e；作者报有人值守的 standalone GUI、内置 NVMe 持久 Data、120 Hz、GPU、SAM、调频、Wi-Fi、双口 USB |
| 能否采用 | **不作为首版启动链。** 默认分支明确说不支持独立 UEFI 与裸机 4K XNU | **主候选，待复现。** PR 描述不是默认构建配方。没有看到同容量机器从关机、无主机线、加载确定产物，到本地登录并再次冷启读回的完整记录 |

两者是同一作者。检索时 #17 开放，24 个提交、79 个新增文件，未见讨论或行内评审；没有找到独立 Denali 复现。默认分支的限制不自动否定另一个分支，#16 的数字也不能搬给 #17。

### 时间线：为什么同时会看到 NOT RUN 和桌面成功

- 12 月 11 日早期：[设计说明](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/docs/SP11-UNIXNU-PORT.md)、[README](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/README.md)、[porting.toml](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/porting.toml)和清单仍是离线状态。`porting.toml` 14 项全部 `planned`，明确早期板级实测来自另一条 EL2 路线。该文件最后一次变更为 `be1de65367`，早于下面的实机报告。
- [43621877](https://github.com/sa3eedo12/Snapintosh/commit/436218773d29c1b983656e85b281208c48a4e845)：作者明确通过 Q1N1 和可返回的 EL2→EL1 跳板到 `bsd_autoconf`，识别同型号三星盘，当时是五个 GPT 项、只读；还报告 SAM、温度、显示与无线探测。**主机辅助的内核进展**，不算脱线启动。
- [4c2c1327](https://github.com/sa3eedo12/Snapintosh/commit/4c2c1327fa3a518aa4c749002c7bfcb25e730b18)：加入第 6 项、SourceStorage 和主机侧部署工具，前五项属于作者原系统。不同于前一条只读快照，亦不同于本机。
- [97e31737](https://github.com/sa3eedo12/Snapintosh/commit/97e31737eebc72f8bb8c7fbbb82ae74e790d3ac0)：作者报告 `NativeLegacyDisplay stage=10`、`surface_found=1`、HID、持久 APFS Data `state=2` 和 EL0 `/sbin/launchd`。**没有单独证明 WindowServer 正常呈现、用户输入有效或没有主机**。
- 12 月 12 日 [f70b6d09](https://github.com/sa3eedo12/Snapintosh/commit/f70b6d09d38e3d66907d6fdc61e7dbbf5ad1501e)：处理 UEFI `ExitBootServices`（EBS）后 PCIe6a D3hot 和 NVMe 关闭状态，明确称 `live standalone SP11 Entry #6 APFS mount`。这是最具体的**独立挂载**记录，不等于完整桌面。
- [6d148f32](https://github.com/sa3eedo12/Snapintosh/commit/6d148f32a5985736c5e87a0aed4f07a236cb6e84) 改 IPI 常量和用户 VA；[315fb0cc](https://github.com/sa3eedo12/Snapintosh/commit/315fb0cc98f3298a93271c6faa92ba0f5e06ad57) 的 GPU 构建明确写硬件验收待做。后续增加 MT2、动态 IOVA、120 Hz、GPU 调频、无线、[SCMI 和 16 GiB bootstrap](https://github.com/sa3eedo12/Snapintosh/commit/a149e65e1e40b6c0f9ff8ef989f1cd08e7c81991)、[xHCI 和 IOPower](https://github.com/sa3eedo12/Snapintosh/commit/06f7c2e45fedcbaa53360a42a029e57ac2be236e)。提交说明中的新增代码不能逐项当作实测。
- 12 月 13 日 PR 正文才给出更高一级的整机声明。作者称上口 USB3 存储通过读写校验，下口 USB2 手机枚举；后者不等于配对或两口均能启动。音频、相机和睡眠唤醒明确不在范围内，验证还用了**外部 UniXNU 工作树**。

判断：记录很可能没有随测试进度更新。不能只看旧台账说“从未启动”，也不能只看 PR 说“下载即用”。应复现提交、外部树、最终配置和实机结果的对应关系。

## 2. 先固定哪一套输入

**R0 = 复原作者当时的依赖关系，R1 = 一次只引入一个已验证的上游差异。** 下面是审计起点，不是已验证的 lockfile。

| 组件 | 固定来源与作用 |
| --- | --- |
| Denali 板包 | `sa3eedo12/Snapintosh@06f7c2e45fedcbaa53360a42a029e57ac2be236e`，[board.toml](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/board.toml)、[清单](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/patches/manifest.json)、[defconfig](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/configs/sp11_macos_defconfig) |
| 核心 | [UniXNU/UniXNU `7b1237932be1c66c85b39ddb702e1473deb1cc3b`](https://github.com/UniXNU/UniXNU/tree/7b1237932be1c66c85b39ddb702e1473deb1cc3b)，按 gitlink 取子模块，不取最新分支 |
| 内核和系统 | [profile](https://github.com/UniXNU/UniXNU/blob/7b1237932be1c66c85b39ddb702e1473deb1cc3b/profiles/os/macos-27.3-26C5035r/profile.toml) 明定 `macos-27.3-26C5035r`、`arm64e`、`target=macosx`、Darwin 字段 `25.5.0`；[Apple XNU `12377.121.6`](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f) 加系统调用/KPI 适配，**不是**该 macOS 随附的原版内核。相同的 27.3 名称不保证 ABI 相同。 |
| EFI 和平台 | [DarwinBoot `59fcf5d493a579d1a8a81b758a06686ff23f3910`](https://github.com/UniXNU/DarwinBoot/blob/59fcf5d493a579d1a8a81b758a06686ff23f3910/DarwinBootPkg/Driver/DarwinBoot.c#L1011) 检查 `CurrentEL` 原始编码 4（EL1），加载 `.adt`；ArmCpu `7620b6517dd101e13467d1bf7eb27602ea6b2d2a`，ArmDTPlatform `e8bd8d5de395c6cbc00d762c1bef57dbd15a448d` |
| 链接与存储 | `UniXNU/XnuPrelink@34c80648e10bb08c13c44502e165fab37342049f`，`UniXNU/RamBlock@00a6e5dd6bb1709e817e13daec7986308cfb6d0f`，`UniXNU/VerifiedRoot@974f043d0c71ba2e60331483a41c6c6d35274ee3` |
| SoC 与 Hamoa | [feeds.toml](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/feeds.toml) 实际只有 `IssacL04/UniXNU-sm8750-common@feaa135df4763e3c19a155402e6b17b124a12e13`；`sm8750` 是共享片段，不是本机芯片。另需 [Yoga 补丁来源 `4ded231bec36f94cf84aaa1f95eeaf047a9baa9a`](https://github.com/ccmd16/UniXNU-yoga-slim7x/tree/4ded231bec36f94cf84aaa1f95eeaf047a9baa9a/patches)和[中断提供者的 ADT phandle 修正](https://github.com/ccmd16/UniXNU/commit/6f346bb4616a5e04e97f7d8fbc5d6a301fb2e7f4) |
| 辅助参考，未证实为作者实机版本 | [UniXNU-sheng `639d6a008625ea9c47c5f1f59cc43bbc1641c5fb`](https://github.com/UniXNU/UniXNU-sheng/tree/639d6a008625ea9c47c5f1f59cc43bbc1641c5fb) 的 `drivers/ShengUfs` 指向 [8f7ea0f20edef952a62233275c2e1ac659f281e2](https://github.com/UniXNU/ShengUfs/tree/8f7ea0f20edef952a62233275c2e1ac659f281e2)。适合作为第一个输入匹配候选，不能认定兼容。 |

R1 对照：12 月 18 日 [ArmCpu #13](https://github.com/UniXNU/ArmCpu/pull/13) 合入 16 槽和多簇修复，但 IPI 范围改变；[核心 #388](https://github.com/UniXNU/UniXNU/pull/388) 窗口外页缓存同步与 [#392](https://github.com/UniXNU/UniXNU/issues/392) 4 KiB 栈/VA 讨论要跟踪，不能按“已合入”处理。`f7ea553bd38d426e0d15011b93e965b2a2cb520c` 调整混合页大小和补丁组织；12 月 19 日 [DarwinBoot #13](https://github.com/UniXNU/DarwinBoot/pull/13) 的 32 MiB 对齐针对 **16 KiB L2**；[UniXNU #401](https://github.com/UniXNU/UniXNU/pull/401) 在 SM8550 DPU 9.0 上验证 UBWC，均非 SP11 现成修复。

## 3. 从默认配置到作者桌面，缺哪些环节

### 3.1 最先可验证的缺口：路径解析

[核心 `patches.py`](https://github.com/UniXNU/UniXNU/blob/7b1237932be1c66c85b39ddb702e1473deb1cc3b/scripts/unixnu/patches.py#L14-L34) 按板型列出的 `arch → device:hamoa-series → os → device:series` 规划补丁。无前缀条目相对所在 series 的目录解析，文件缺失会报错。逐项比对非截断 Git 树发现：

| 固定 Yoga 树存在、SP11 对应位置不存在的路径 | 原始文件 SHA-256 | 作用 |
| --- | --- | --- |
| `patches/xnu/hamoa-oryon-smp.patch` | `4046d6e2fac0df009a1d3218c78be5b84ce3940e6f1c8790dee1cf457fd47408` | `hamoa-series` 直接引用 |
| `patches/xnu/macos-4k-stack-alignment.patch` | `c983294e0dc0e7076756d8df2f513e63906b733ac6c49329f7d513e627e5eb3c` | `series` 直接引用 |
| `patches/armcpu/hamoa-12-cpu.patch` | `70077fff052f0337ed8f3e20cbf2f4b8f3f9a8f1046a732f343b29aaa1f144bd` | 清单列出，作用于 ArmCpu；不是上述两条 XNU series 的普通条目 |

这是**静态确认的准备缺口**，不是已运行得到的报错。不能假定清单中的 `upstream_ref` 自动变成磁盘路径。需确认外部装配过程，记录来源、路径、顺序、应用前后哈希；清点同名修正是否已经集成，不重复打补丁。板包另有 `patches/xnu-12377/` 的 5 份补丁，含 16 GiB bootstrap、47 位用户 VA、idle recount 等，不能由文件存在推断它们都进了所选内核。

[核心 `kernel.py`](https://github.com/UniXNU/UniXNU/blob/7b1237932be1c66c85b39ddb702e1473deb1cc3b/scripts/unixnu/kernel.py#L167-L213) 在装配树 `scripts/` 查找相对命令。三个 `build-sp11-stage*` 位于板包，非原始核心；脚本又用自身解析路径确定 `TREE_ROOT`，并通过 `UNIXNU_DEVICE` 找板源。要验证装配后的实际路径、编译记录和 `kernel_target` 导入，不能凭两个目录相邻或随意建符号链接断言能编。

### 3.2 编译进归档、加载与成功挂载是三件事

- Stage 1 包含 weak attach，启动钩子仅在符号存在时调用，返回值可被忽略。defconfig 也确实对 Stage 2/3 若干 `.a` 使用 `-force_load`。既不能说“所有驱动完全没编”，也不能说“进了 `.a` 就能用”。必须核对最终链接图、符号来源、运行开关、服务发布及实际 I/O。
- 默认关闭 `XNU_SOURCE_STORAGE`、`XNU_NATIVE_RAM_BLOCK`、Data 挂载、原生 LegacyDisplay 和 Adreno 等。Stage 2 构建出 `SP11NvmeService.cpp` 和 SAM Bus/解析逻辑，不等于 `SP11NvmeRootTransport.cpp` 和 `SP11SamHidDevice.cpp` 已链接。Stage 3 有 USB 核心逻辑，不等于完整 `SP11UsbXhci` 注册。
- `board.toml` 的归档列表没有直接调用 `build-sp11-{storage-runtime,gui-hid,adreno-x185,ath12k-wifi,qca-bluetooth}.py`，默认 `gpu_addon=false`。缺实际桌面配置、补丁安装及附加构建顺序的可追溯证明。要按最终产物反查，不按菜单名判断。
- [DTS](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/dts/sp11_denali.dts) 的多个外设为 disabled。[ADT 生成器](https://github.com/UniXNU/UniXNU/blob/7b1237932be1c66c85b39ddb702e1473deb1cc3b/scripts/unixnu/devicetree.py#L377-L414) 只导出启用且有 `unixnu,adt-name` 的硬件节点。还有直接附着的代码，必须把 ADT 可见性和直接 attach 分开核验。注意 `AAPL,phandle`、父引用、字节序、两种时基（物理 19.2 MHz 与通用补丁中 24 MHz 换算）和 SMP 编号冲突，见[本机审计](DENALI.md)。
- [Stage 1 打包器](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/scripts/pack_stage1_esp.py#L121-L190) 默认是 1 核菜单，还提供 12 核、只读探测和 Stage 3。生成 ADT 时 `root_policies=False, data=False`，该版生成器 `trust` 和 `addon` 也默认 false。核心文件为 `BOOTAA64.EFI`、`DarwinBoot.efi`、`kernel.macho`、`kernel.macho.adt`，清单仍写 `NOT RUN`。**不是可安装桌面镜像。** 它会先删除已有输出子目录 `esp/`，不能指向现有 ESP 或资料目录；可选并列菜单也不属于目标。

### 3.3 已定位但仍需锁定的外部输入

1. [存储构建脚本](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/scripts/build-sp11-storage-runtime.py) 依赖 `SP11_STORAGE_REFERENCE`、`SP11_ROOT_POLICIES`、UniXNU 树中的 ShengUfs 及 `build-sheng-source-storage.py`。它对上游文本做精确替换、再执行生成的构建程序。先审查生成前后差异，不能从网络直接执行。
2. 上述 `639d6a00` 候选中已找到 12 个关键文件：`package/` 下 `SourceStorage.cpp`、`SourceRootPolicies.cpp`、`SourceRootBinding.cpp`、`GpuPowerBoard.h`、`ThermalProbe.h`、`ThermalPolicy.h`、`BootLatencyTrace.h`；`scripts/` 下 `legacy-display`、`software-aes`、`hid-device`、`net-ether`、`usb-xhci` 各自的 `-26C5035r.json`。核过 SourceStorage 的三个边界和政策大小常量。**文件齐不等于版本吻合。**
3. 对 ShengUfs `02a67a796f0ce193e48ad7a6de286db0ac256793`、`8f7ea0f20edef952a62233275c2e1ac659f281e2`、`86a85bb87d125f2d3b1c2fd4d8a14a8b3b9b6146` 静态计数：`NativeUfs.cpp` 三个函数、`RootCommands.h` 三个 I/O 函数和 `RootLayout.h` 两处锚点分别都只命中一次，但实现内容有变。只用正则成功无法证明 API 或写入语义相同。
4. [GUI/HID 构建器](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/scripts/build-sp11-gui-hid.py) 限 `26C5035r`；核对 Xcode、SDK、编译目标、`IOPlatformExpert.cpo.json`、`IOService.cpo.json`、vtable 和版本匹配。GPU 还需 SM8550 公共源、Linux X1E 参考及 `gen70500_gmu.bin`、`gen70500_sqe.fw` 等。无线要单独解析 Ath12kWifi、QcaBluetooth、板级数据和许可。不能借另一个 build 的 ABI、KDK 或机器私有数据硬凑。

## 4. 盘上究竟放什么

**两套方案的磁盘格式不可拼接。** Yoga 的驱动暴露 APFS 与相邻 iSC，另有日志保留区；SP11 的参考脚本则把 `SHNGROOT` v2 布局放在标有 Apple APFS 类型的 GPT 项里，包含多个窗口、对象和校验表，经 SourceStorage、RamBlock、VerifiedRoot 组合向上发布。GPT 类型、分区头是否为 APFS、实际的根设备、Data 是否持久化要分别验证。作者称 APFS Data 可挂载，不能推出整个第 6 项都是可直接挂载的标准 APFS 容器。

| 位置 | 静态可见行为 | 结论 |
| --- | --- | --- |
| [通用判定](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/include/sp11_hw_map.h#L380-L383)与 [探测服务](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/drivers/nvme/SP11NvmeService.cpp#L156-L166) | `SP11_NVME_MACOS_GPT_ENTRY=5`；编号判定为 **≥5**，探测服务默认目标 5、默认只读 | 编号门槛不是“只允许第 6 项”，也不是说它会自动写第 5 项。 |
| [根传输](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/drivers/nvme/SP11NvmeRootTransport.cpp#L126-L146) | 默认 6，拒绝 **小于 6**；存在两种请求可写的条件；窗口还要求 APFS 类型与 4 KiB 对齐 | 这是下限，不能独立证明唯一目标。两个控制器路径的所有权、并存状态和最终开关要查实。 |
| [公共引擎](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/drivers/nvme/sp11_nvme_core.c#L708-L746) | 主 GPT 头和条目 CRC、有效范围、类型、已收录条目互斥、写窗口；根传输另存启动几何 | 有实质防护，但主表 CRC 不能同时证明目标身份、备用表一致、所有条目均覆盖或跨重启耐久。 |
| [根传输写入](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/drivers/nvme/SP11NvmeRootTransport.cpp#L315-L361) | 4 KiB 请求按实际 LBA 拆块，有 `fua` 要求时成功后再发 Flush；同步缓存另发 Flush | 不要写成逐条硬件 FUA。需验证完成顺序、超时、迟到完成及重启持久性。 |
| [Q1N1 部署脚本](https://github.com/sa3eedo12/Snapintosh/blob/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11/scripts/sp11_q1n1_flash_userdata.py#L66-L88) | 明确取第 6 项、名字 `userdata`、类型和对齐，最后发布 SHNGROOT 头 | 这是另一套主机辅助写盘流程，**不执行**。最后写头的事务顺序有参考价值，不是本机安装器。 |

本机现有两项均不属于候选。**不把保护常量降为 2，不造占位分区，不借现有 ESP / GPT 间隙写诊断日志。** 先建立完全无写接口的探测版本，再在合成盘验证统一的目标授权和故障行为，见[磁盘与恢复设计](DESIGN.md)。

## 5. 复查用指纹

下表为本轮对上述固定提交所取原始文件字节计算的 SHA-256；供下次核对，不是签名、构建产物哈希或授权证明。可由 GitHub 原始文件或相同提交的 Git blob 字节复算，避免换行转换。

```text
06f7c2e / unixnu/sp11/
a1c035057aec69dd265103e6f30ac76bd75e5d1ed69ef4c61917ec336f00760b  board.toml
6d2689f4a2c379d9a52156c2140cff7d0954513c094316a0c8b951bda7fc7f10  dts/sp11_denali.dts
1dfc7317e018fd3faa0093933f7ed0a73da447a1f762bd370a17c054088c4323  patches/manifest.json
c70d0338d15036b6616aa38a0d22b9c9742fa5cd64dd102af5b79186b2745220  include/sp11_hw_map.h
a7d6ecfd9e17cc17b490ce7dbd03df67b6e8aefff433df145112334a6962677b  scripts/pack_stage1_esp.py
80a67dc6bf5bdf6e2e234143fa2140b7295dd3b1eff784f8de674c522f1cc1ec  scripts/build-sp11-storage-runtime.py
0a50b93ac272bb22c8664452e5cb5dc88723835284c0abf4c1b213c5ef9c9584  scripts/build-sp11-gui-hid.py
d08bbdd174b2bd808d1d3b19c38c1fdf25dfc9125300b173591c82a008c5dd99  drivers/nvme/SP11NvmeRootTransport.cpp
6d341c945abe45e3984d48227341b6c2f7605ba6db1b291ca40402af6b208d3d  drivers/nvme/sp11_nvme_core.c
7b12379 / UniXNU/UniXNU
c2b2b644f6b022190ceba6708e8810d4e11088632ececf8f17a21cd705d0cb21  profiles/os/macos-27.3-26C5035r/profile.toml
5057ceb / sqlsec/Snapdragon-Hackintosh
69585791b4691eedd3f8da8b54a98ac05f25ac09d152ae22580db9af205253b5  tools/stage1-kernel/build_x1e_adt.py
```
