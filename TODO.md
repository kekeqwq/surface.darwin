# TODO · Denali 原生 macOS 首版

**更新 2026-12-21｜A1 完成；A2 的 md0 到 PID 1 查找；A3 已在 TCG 只读挂载真正的 OS 根，原认证拒绝 `EAUTH=80`；坏 App 表使三卷在发布前全部撤回。已核对恢复写请求、普通 panic 和隔离停驻；另一内核完成合成 APFS Data 的跨启动文件回读。** 先读[本轮记录及证据](R0.md)。 新会话不需要读取旧会话历史，先读 [README](README.md)、[源码审计](SP11-AUDIT.md)、[本机硬件](DENALI.md)、[架构与恢复](DESIGN.md)，跨平台细节查 [ARM-PORTS](ARM-PORTS.md)。

**首版的终点是原厂 UEFI 默认从内置 NVMe 启动 macOS 单系统。** 验证时允许用现有 NixOS 做虚拟化；单测、虚拟机、外置原生根、`launchd`、内盘 Data 挂载、手选一次进桌面都不能算首版完成。

## 0 · 已有依据，不要重复从头搜

- [x] 同款有作者报告，PR #16 为 USB 主机和额外 EL2 路线，#17 才是 UniXNU 候选。未找到独立的 16 GiB Denali 整套复现。
- [x] 锁定 PR #17 `06f7c2e45fedcbaa53360a42a029e57ac2be236e`、核心 `7b1237932be1c66c85b39ddb702e1473deb1cc3b`、`26C5035r` profile 与外部参考。已查树、关键源码与文件哈希，不代表已验证构建。
- [x] 经已固定主机身份的只读 SSH 核对：2076 OLED、X1E80100 rev 2.1、12 核、16 GiB、19.2 MHz、Linux EL1、无 `/dev/kvm`，三星 1 TB 512 B 扇区，仅 ESP + 加密系统两项。
- [x] 区分公开 XNU 和完整 macOS 许可。常规 Apple 许可不允许在 Surface 上运行完整 macOS，虚拟化验证也不例外。
- [x] 已知高风险差异：板包缺相对补丁、额外树和 ABI 输入未闭合、默认 ESP 非桌面、IPI 候选范围冲突、NVMe 两种编号门槛与本机不匹配。

## A · 先做隔离验证

机主授权自主在线测试，包括按需免密 sudo。需要本人操作才联系；重启后可能需机主用 key 解锁，未安排在场不主动重启。机主计划在正式实装时亲自清表并新建 GPT；不迁就旧编号，不为测试动现盘。

### A1 · 第一份可交付物：可复核的依赖差异表

- [x] 核对 `~/Repos/surface.darwin/` 与机主要求。A1 只做本地准备和公开源审查；不预设 Git、远端、CI 或新分支。未改 `surface.nix`、`flakes`。
- [x] 对 [SP11-AUDIT](SP11-AUDIT.md) 的 R0 逐项生成清单：来源 URL、完整提交、相对路径、SHA-256、许可、引用位置、落点、是否必需、状态 `存在 / 缺失 / 未核 / 受限`。同一声明出现两个修订时保留差异，不悄悄换成 HEAD。
- [x] 静态展开 `board.toml → feeds → patch_series → archives → defconfig → payload`。先复核两个相对缺件 `hamoa-oryon-smp.patch`、`macos-4k-stack-alignment.patch` 与 Yoga `4ded231b` 的指纹，再查 `hamoa-12-cpu.patch` 和 ADT `AAPL,phandle` 修正的实际接入点。区分应用到 XNU、ArmCpu、生成器和板包的修改。
- [x] 对照核心 `scripts/unixnu/{patches,kernel,devicetree}.py`：核对装配树、脚本相对路径、五个额外 XNU 补丁是否选入、实际装载的归档/符号和 ADT 节点。区分 `weak attach`、`-force_load`、开关与实际运行。
- [x] 以 `UniXNU-sheng@639d6a00` + `ShengUfs@8f7ea0f2` 为**候选**核查 12 个外部参考文件及精确文本变换。列出仍缺的政策输入、版本化 ABI、工具链、固件、头文件及适用许可。不能把“找得到文件”标成“能出桌面”。
- [x] 检查 #17 是否有新版或独立报告，重点要最终解析配置、构建树差异、16 GiB 机型、无主机冷启、真正根盘和恢复记录。没有新增证据不必反复检索。不把不同机器的成功合并。

**A1 出口：**交付依赖差异表、最早可确定的失败点、仍需验证的假设和下一项最小测试。即便没有任何私有输入，也应能用固定公开树完成本步。不得为了得到 PASS 偷用作者工作树、跳过校验或运行写盘脚本。

### A2 · 可重建的开源部分与只读版本

- [x] 已审阅宿主测试与本轮所用脚本、记录工具链、许可边界和未闭合输入。Mac CLT 能编 P0 和 13 个 freestanding `.o`，不能据此认定 SDK 就绪。
- [x] `patches.prepare` 真实工作树与 A1 合成一致，离线恢复 5 个 TrustCache 头。[原版 CLT 对照失败](evidence/installhdrs-clt.txt)；显式 CLT `libexec/migcom` + `iig-port` 独立候选生成 18 个 DriverKit 头。用 `bash tools/check.sh --tcg --iig-port` 复跑，准备方法见 [R0](R0.md)。
- [x] 14 个[隔离对象](evidence/a2.txt)重复编译（含 XNU IOKit 三单元）；4 KiB、12 核三簇、MPIDR 映射和 ArmCpu 8/12 槽差异通过编译期检查。不是 XNU 原生构建记录或真实驱动验证。
- [x] 显式 Xcode 27.3（不改全局选择）完成 `installhdrs`、firehose、全量编译、归档与独立链接。保留两个基线失败；C2 与板级 ABI 两套链接、静态完整性校验、原版 provider、fileset 及执行证据见 [xnu.json](evidence/xnu.json)。
- [x] 磁盘隔离下 TCG 单核裸 XNU 与带扩展的 fileset 分测。后者有屏/无屏到根搜索，空白 md0 失败重试，HFS+ md0 成功挂载并尝试启动不存在的 PID 1。没有证据表明进入用户空间或在实机可运行。
- [x] 从干净输入复核作者宿主测试：`verify_sp11_unixnu.py`、`tools/test-sp11-unixnu-port.py`、`tools/test-sp11-unixnu-{hwmap,stage2,stage3}.c`。先记录基线与编译命令，覆盖 ASan/UBSan，记录 SKIP/FAIL，禁止用作者自报 13/13 顶替本地执行。
- [x] 增加本机合成样本：16 GiB 与 32 GiB、高位有洞、EFI 描述符步长不同、过期 map key、19.2/24 MHz、双 MIDR、8/12/16 槽、最高 INTID 991/1019、ITS 有无、错误 phandle、不可用中断区间。未知信息要使相应功能停止。
- [x] 独立 P0 EFI 探针：重复构建、Mu ABI、PE、链接图、通用固件模拟有屏/无屏返回。DTB 与 ADT 模板双生成、反解及 phandle 负例通过。非实机。
- [x] [P1 独立 EFI 窗口验证](evidence/p1.json)：Denali 版 6 GiB 申请仅限宿主 mock；在 TCG 中拒绝异机 CPU。独立模拟版核验 256 MiB 实际申请、释放及三次内存图，无屏和空间不足均在申请前返回。四例均回到 BDS；返回后有私有闪存写活动，不当成实机无写证明。
- [ ] 分出单核 GOP、SMP、只读 NVMe、SAM 输入等互不混淆的候选。检查 ARM64 EFI 头、最终 ADT、Mach-O 架构、链接图和文件清单；生成两次比对，解释所有预期差异。探测版不得带介质写入和隐式盘上日志路径。
- [x] [分开记录](R0.md)通用 EFI 产物、XNU 编译、预链接、完整载荷四个结果。前三项通过隔离验证；未生成完整系统载荷。
- [ ] R0 到达可验证阶段后，独立评估新版 ArmCpu 和窗口外页同步，禁止一次整体换版本。

### A3 · 先在合成盘上证明不会写错

- [x] 建模本机两项 GPT 和作者多分区示例；本机两项必须全部拒写。补齐编号 5/6/7、同名错误类型、同型号不同盘、主备 GPT 不一致、条目截断、重叠、最后 LBA、非整块、512/4096、乘加溢出、重置和换盘；预期允许集合外任何请求都拒绝。
- [x] 比较 `SP11NvmeService`、`SP11NvmeRootTransport` 和部署端；模型已覆盖独占、超时重置、迟到/重复、Flush 失败、假成功与邻区不变。两台主机上 R0 C mock 均拒绝当前合成盘 128 个目标。
- [x] [virt-ro](evidence/nvme-tcg.json) 只读 Identify、双 GPT、正常/备份损坏两例；[virt-root](evidence/block-tcg.json) 限定单个合成窗口，IOStorageFamily、签名头、块表和逐块校验，挂载后根认证失败。均无 SP11 介质写服务，模拟器观测 0 写、0 Flush；不等于实机资格。
- [x] [板级存储候选](evidence/storage-runtime.json) 19 个公开头、10 成员归档和强制加载静态链接；固定参考目录缺完整清单及 3 份表，外置表模式可编（后续已独立恢复三份表和完整策略），原始 `bsd_init` 无启动调用点，含写服务，禁止启动。
- [x] [RamBlock 宿主](evidence/persist-host.json)和[独立可写 virt-data](evidence/data-tcg.json)：固定合成盘，NativeRamBlock 真实块请求、SP11 C 队列、跨 QEMU 进程回读、不同种子、备份表分歧、同步失败后拒写和未提交页隔离。仅验证合成块，不是 Data 卷或实机持久性。
- [x] [GUI/HID 静态组合](evidence/gui-abi.json)：完整 22 成员归档，7 份虚表核验，与存储归档一起链接和预链接，复建一致。9 个本地回退不等于实现；此内核有写入路径，不启动。GOP 原版测试 7 过 1 编译失败，独立围栏对照和 KeyStore 宿主测试通过。
- [x] [独立 virt-gop](evidence/display-tcg.json)：4 例单核 TCG 至根搜索，phase 3 的一帧由 QEMU 外部读回 480,000 像素全部匹配；phase 4 另证真实 Legacy Display 注册。无屏和仅分配对照均未注册。不是窗口系统、OLED 或输入验收。
- [x] [virt-apfs](evidence/apfs-tcg.json)：实际 IOMedia 发布、卷 UUID 选择、APFS 读写挂载、文件同步、`/private` firmlink 回读。错 UUID 未选中、未挂载。HFS+ md0 无用户态，独立实验调用点不是完整 macOS 启动链。
- [x] [virt-commit](evidence/commit-tcg.json)：三次独立 TCG 进程复用同一临时文件，创建、错误存储摘要拒绝、重新打开。核对实际 NVMe 传输与已提交页面、跨启动读回、正常卸载和控制器停止。未证明真机耐久性。
- [x] [App 宿主全表](evidence/volumes.json)：按 Erase 身份核对三卷来源，取 App 并验证 13,312 块。SHNGROOT v2 三窗口、三表仅规划；真实读取逻辑通过缓存驱逐、变异及并发测试。该实验只覆盖 App，不更新它的历史快照。
- [x] [virt-app](evidence/app-tcg.json)：TCG 分别验证按需缓存、整表驻留与坏表拒绝。核对实际设备与策略、只读 APFS、文件头、正常卸载。App-only 被正式根计划拒绝；没有执行卷内程序。
- [x] [virt-pair](evidence/pair-tcg.json)：补入派生 BSD 的 post-`vfsinit()` 调用，真实 SourceStorage 准备两份合成窗口，SystemOS 先于 OS 发布。设备和 provider 匹配仍返回 `EAUTH=80`。签名、表、选择器、介质分别变异；不把测试锚当安装授权。未改原板级配置。
- [x] [virt-guard](evidence/guard-tcg.json)：两个原版对照分别观测到恢复属性设置成功而同步未就绪、panic 请求平台重启。五个隔离用例均保留拒绝，停驻单个测试 CPU。不是控制器停机、固件无写或实机恢复证明。
- [x] [本机 Type Cover 静态布局](evidence/cover.json)与[无盘 virt-hid](evidence/hid-tcg.json)：原板包漏掉第 22 键槽和 `04` 触点；适配后经真实 SAM 解码、IOHIDDevice、IOHIDInterface，私有客户端核对全部 37 份合成报告。停用和坏 CRC 均零报告。未接实机 UART，未测热插拔、事件服务或桌面。
- [x] [SystemOS 归档](evidence/archive-SystemOS.json)和[两份真实辅助卷](evidence/cryptex.json)：原始 SystemOS 才对应 Erase SHA-384。参考签名与 C 全块验证、APFS 当前 checkpoint、两层 OMAP、完整目录树和所有文件哈希记录均通过。SystemOS 实际缓存目录为 `/System/Library/dyld`，不是非 union 分支的默认目录。IM4P 不等于个性化授权。
- [x] [virt-system](evidence/system-tcg.json)：独立只读模拟 NVMe，真实 SystemOS 的共享缓存主文件和 JavaScriptCore plist 已完整读出，47 段哈希通过，旧路径返回 `ENOENT`。表尾变异在发布前拒绝。两例均零写、零 Flush、模拟控制器已停止。没有启动 dyld 或操作物理盘。
- [x] [OS 导出](evidence/OS-export.json)、[OS 宿主审计](evidence/OS-volume.json)：固定 RAW 同时匹配参考头和 Erase。三卷合计 4,263,936 块经原版 C 验证。OS 没有 sealed 位、完整性对象、卷组或快照。复核 1,773,544 条目录树记录、16 个文件、6 个程序的 arm64e CodeDirectory 和原始静态信任缓存；不是 CMS、个性化或启动授权。
- [x] [virt-triad](evidence/triad-tcg.json)：按 SystemOS → App → OS 启动，真实 OS 只读根、设备和 provider 匹配，保留 `EAUTH=80`。坏 App 表触发逆序回滚，无根搜索或 IOStorage 请求。两例均零 NVMe 写和 Flush，控制器已停止，测试 CPU 已停驻。复建和两次重放通过。
- [x] [CanonicalMetadata](evidence/OS-canonical.json)：内存解包 55 帧，523,781 个目录项、41,351 个 sibling 和 254,306 个外部流均与 OS 绑定。21,871,492,462 B 逻辑内容的 2,038,430 条摘要全部通过，根目录 btime/mtime/ctime 不同。未从该库验证内联和空文件或 xattr 值，未重建 seal 或验证个性化。
- [x] [实际编译与目录模型](evidence/boot-layout.json)：10 个编译单元、三卷生成 UUID、VFS 支持及未启用的启动调用已核对。按 18 条 firmlink 投影 9,722 个 Data 名称，逐项对照 SystemOS/App 两种访问路径，比较 30 对同名文件。没有制作 seed、执行联合挂载或变更根认证。
- [x] [单核 EFI → XNU 交接](evidence/span-tcg.json)：正式四例、独立重放及第二轮新采一致。三正例通过 EBS 并到达根搜索，坏 ADT 返回 UniXNU 并关闭自动倒计时。逐页排除与回收计数为 TCG 观察，不能放行实机。
- [ ] 补完共享回归：P1 的旧失败轨迹与原基线已单独复核；整套第二轮因可用空间跌破 11 GiB 在 P1 前停止。
- [x] [PCIe6a 身份原型](evidence/pci-identity-host.json)：只读已发布的 EFI PCI I/O，34 个宿主对照、6 个间接调用点、两份 ARM64 对象复建一致。不启动，无配置写入、NVMe 命令、EBS 或 DMA。
- [x] [DMA 接管与释放的宿主模型](DESIGN.md#51-nvme-dma-缓冲区何时能释放)：旧绑定、新绑定、每页 IOVA 和可回收性分开检查；22 个有序事件，五类故障在每一处都保留缓冲，8 项专项通过。模型不接入驱动，不能视作硬件观察。[固定 Linux/SP11 DTS 对照](evidence/pcie-layout.json)另证分离配置窗口与 SMMU 保留声明，未获实机 StreamID 或映射证据。
- [x] [独立 P2 ARM64 EFI 构建](evidence/pci-entry-build.json)：Denali 与 TCG 负控分开，重复链接、调用/修正核验及宿主外壳测试通过。
- [x] [P2 TCG 缺目标校准](evidence/pci-tcg-calibration.json)：两次独立运行及离线重放；两组 PCI I/O 查询均关闭并回到固件菜单。Denali 本身仍未运行。
- [x] [Denali 单核 ADT 投影](evidence/denali-single-adt.json)：固定 FDT 仅停用 11 个次核，导出的 ADT 去掉次核与 PSCI，保留 CPU0 和 GIC 的本机参数。内存仅为声明的空模板，不含启动策略、介质或运行产物。
- [x] [Denali 内存交接宿主合同](tools/denali_handoff.py)：对选图、实际头部、最终图、EBS key、完整 GOP、保留区及 ADT 排除表做失配检查；不执行 EFI，不代表实际接管。
- [x] [Surface Linux 只读 PCI 资源和 IOMMU 绑定观测](evidence/surface-pci-live.json)：经机主修正的 SSH 地址执行两次独立采集，完全一致。固件退权及真实 DMA 绑定仍未证明。
- [ ] 独立验证 EFI 实际枚举/返回、固件退出、DMA 域和队列接管。已导出仅供手选的 `build/p2-manual/DenaliP2.efi` 并回读哈希；未写介质、未运行，也不是安装引导器。保留 `EAUTH`，另验合格的已安装系统根、实际联合查找与持久 Data；不能把测试密钥或参考锚用作安装信任，禁止改常量适配现有第 2 项。
- [x] **可选**：Mac TCG + EDK2 已验证 EFI 协议与返回，临时只读 FAT、无网络、无直通、无真实 ESP。无新增收益，不在 NixOS 重装模拟环境。未模拟完整系统重启。

**A 出口：**存在可重复验证的最小候选，并有“当前盘绝不成为写目标”的测试证据。启动配置无法追溯时留在 A，转查 [路线 B](DESIGN.md) 设计，不拿真机试错。

## B · 实机前置条件

机主已明确这台 Surface 仅用于测试，不要求恢复现有 NixOS 或先验独立救援盘；不再做这项前置。只在确需操作介质、解锁或现场观察时约机主。

- [x] 在线复核 Gen 55、booted=current、Gen 52/55 链接存在、0 failed，未动 ESP 和 BootOrder。实机试启前再次检查健康和待机测量状态。
- [ ] 实机实验明确供电、启动来源、观察上限与停止规则。外置实验介质如需写入，先辨认实验介质与内盘；没有独立救援验收要求。
- [ ] 分别确认许可和测试范围。EFI/开源测试仅用允许的组件；未取得适用的完整系统授权不进入相应步骤。重启、试启动、改启动顺序、写外置盘、写内盘和抹盘是不同授权，不自动继承。

## 现场联调清单 · 需要机主在场的项目

现场操作以 [RUNBOOK](RUNBOOK.md) 为准。不要拿早期诊断包覆盖当前 U 盘。

- [x] [P2 身份观察](evidence/p2-denali-screen.json)及返回；不是介质访问。
- [x] [DenaliShadow 内存投影](evidence/denali-shadow-field-tail-compare.json)及返回；仅为 EBS 前观察。
- [x] [MarkerLive 实机交接](evidence/denali-marker-live.json)：真实退出启动服务，DarwinEnter 绿块及独立 ARM64 合成载荷棋盘格均可见；未运行 XNU。
- [x] [实机插桩 XNU 首核入口](evidence/denali-entry-live.json)：在 `_start_first_cpu` 写入早期异常向量并读取启动参数后绘制四条白色竖条，刻意停驻。
- [x] [首核栈指针及启动页表](evidence/denali-tables-live.json)、[诊断映射下的 MMU、高虚拟地址执行及双栈短读写](evidence/denali-mmu-live.json) 已分版实测。
- [x] [TCG `arm_init` 入口及两个 Mach-O 头](evidence/denali-c-entry-tcg.json)：精确补四页只读不可执行 KVA 映射，不映射分配前的 16 KiB。十条竖条后停驻，不执行集合重定位。
- [x] [Denali `arm_init` 入口实测](evidence/denali-c-entry-live.json)：绑定重新链接后的入口及函数体，十条竖条确认读过两个 Mach-O 头字段，仍在重定位前停驻。
- [x] [TCG 固定零 slide 的集合重定位实验](evidence/denali-rebase-tcg.json)：原例程返回，核对集合上下界，停在 `arm_static_if_init` 前。[Denali 实机](evidence/denali-rebase-live.json) 同样显示十二条白线。
- [x] [TCG 启动参数复制及前期 Platform Expert](evidence/denali-platform-tcg.json)：`PE_init_platform(FALSE)` 返回，启动参数副本及 CPU0 时基属性通过检查。
- [x] [Denali 前期 Platform Expert](evidence/denali-platform-live.json)：机主口述十四条竖条及两方块齐全，未审阅照片。
- [x] [一次启动的 pre-VM 批量诊断](evidence/denali-prevm-tcg.json) 两次 TCG 及 U 盘回验通过。
- [x] [首次 pre-VM 批量实机](evidence/denali-prevm-live.json)：四白一绿，计数器通过，最终检查点未出现；ADT 声明范围比管理窗口末端少 16 KiB。
- [x] [细分边界批次](evidence/denali-prevm-bounds-tcg.json) 两次 TCG、Denali ADT 更正及 USB 回验；[机主实机报告八白一绿](evidence/denali-prevm-bounds-live.json)。
- [x] [完整 VM 批次 TCG](evidence/denali-vm-batch-tcg.json)：`arm_vm_init` 返回，TTBR1 对应正式根且早期分配界限检查通过。未部署实机。
- [x] [仅头部 VM 对照](evidence/denali-vm-head-tcg.json) 两次通过：模拟器 VM 仅管理固件已分配的头部，原始启动映射仍较宽。`tools/denali_vm_layout.py` 独立核对 Denali 的 115 个完整块及首尾 632 页。
- [x] [精确启动映射 VM 批次](evidence/denali-vm-narrow-tcg.json) 两次 TCG：两套初始映射仅覆盖固件分配头部，随后完整 VM 返回并核对 TTBR1 和分配边界。
- [x] [活动地址转换边界](evidence/denali-vm-translation-tcg.json)：两次 TCG 实测两个地址空间中首尾页可翻译、相邻未分配页不可翻译，之后完整 VM 返回。程序集已有 Denali 几何分支，未实测。
- [x] [VM 前后屏幕标记](evidence/denali-vm-display-tcg.json) 两次 TCG 通过，实机驱动和载荷已写入并回验 U 盘。
- [x] [实机首次 VM 批次](evidence/denali-vm-display-live.json) 只见左白一绿，未确认 VM 返回。
- [x] [细分 VM 阶段实机](evidence/denali-vm-split-live.json)：左白一绿，只到 `arm_vm_init` 调用前；失败窗口收窄至入口至 `arm_vm_excluded_init` 返回之间。今晚实机试验暂停。
- [x] [VM 失败根因](evidence/denali-vm-seed-fix.json)：Denali ADT `random-seed` 全零 → `early_random` panic。构建时以主机熵填充，U 盘已只读回验。待实机复测七白一绿。
- [ ] **自主探索（实机暂停）**：按 [HARDWARE-PARITY.md](HARDWARE-PARITY.md) 推进——VM 复测通过后验证中断与 SMP；各硬件（显示/GPU/NVMe/输入/USB/Wi-Fi/BT/音频/相机/NPU/电源/USB4）先模拟验证，实机标记陆续计入。目标：与同芯片参考仓库硬件支持对等。另行验证 NVMe 退权、只读介质路径和 SAM 键鼠，P2 不授予 DMA 接管许可。
- [ ] **最后单独授权：正式迁移和交付验收。** 确认合格系统根、持久 Data 和最终 GPT 后，由机主清表；随后按 E 做默认内盘冷启/重启、本地登录和 OLED/键鼠交互、写入/跨重启读回、正常关机。不用旧系统或外置系统充数。

## C · 原厂 UEFI 的可逆实机验证（非首版）

- [ ] C1 外置、无内盘写入的 EFI 探针：核对入口 EL、GOP、计时、内存图与候选窗口，正常返回固件；另一次独立冷启复核。保留原厂链，禁止修改固件或抢占调试串口。
- [ ] C2 单核：可见阶段码跨过 EBS，证明页表、异常、日志、定时器、PAC/ABI 和 BSD 初始化各自到了哪一步。确认原厂驻留层与额外监控器的区别，若仍需另建来宾则不再作为交付路线。
- [ ] C3 先只读温度/电量和停机保护，再分簇扩核；逐核确认在线、timer/IPI 双向和时钟无显著漂移。IPI 所有权未查明就保持单核，不试写候选 SPI。
- [ ] C4 接管后只读 NVMe：核对 PCIe6a 状态、DMA 和控制器身份、GPT 几何与拒写结果；分开验证 SAM 键盘、键释放、触控板基本指针。失败后能返回完整 NixOS，不碰现有加密卷。
- [ ] C5 在有权使用的独立测试载荷上逐级验证根、Data、`launchd`、WindowServer、实际面板、键鼠、重启回读。外置根需要 EBS 后自己的 USB 存储栈。**不能**因为外置根做不通就直接抹内盘。

## D · 内盘迁移，必须单独决策

- [x] [候选 GPT 只读合同](tools/install_gpt.py)：合成 512 B 逻辑扇区，完整保护 MBR 与双 GPT 一致；独立几何和 GUID 计划不符即拒绝。[候选 FAT32 读回](tools/esp_fat.py) 已在同一稀疏镜像验证 GPT→ESP→固定路径文件→默认项绑定。尚未选定实装布局、验证 APFS 内容或读取真实内盘。

- [ ] 以可重建性、设备直接交接、持久写入和可恢复性选定 A 或 B。正式实装由机主清表、新建 GPT；不保留 LUKS/ZFS。事先画出目标 GPT、每个区间的用途/所有者、系统和 Data 的真实后端、恢复与候选版本空间；审查跨版本兼容。不要照抄第 6 项、日志区或 EFI 路径。
- [ ] 在合成盘上验证完整安装、读回校验以及可识别的中断失败；不能把写成但无法启动的状态当作成功。不要求恢复旧 NixOS。
- [ ] **实际清盘前核对明确盘图和唯一目标设备。** 仍分开核对技术资格与不可逆操作范围；无需先验独立救援。
- [ ] 仅当全部前置满足，按另审通过的事务方案迁移并读回校验。首版只有 macOS 及必要的 ESP/恢复结构，无日常 Linux、Windows 或其他启动宿主。拔掉外置盘和主机线再做 E。

## E · 首版发布判定（建议的最低验收，不是已有成绩）

默认启动项已有[离线宿主检查](DESIGN.md#53-单系统切换和维护)，覆盖缺失 `BootNext` 证据、错序、克隆 ESP、错误几何和同名异字节 EFI。仅有合成输入，不能给下面的真实冷启条目打勾。

下列**全部通过**才标首版；建议次数是工程最低样本，不宣称统计可靠性。中途失败保留全记录，修复和更换版本后重新跑受影响的组。

- [ ] **启动**：同一最终产物连续 5 次真正关机冷启 + 3 次系统重启，至少一次完全离线；原厂 UEFI 默认进本地登录，不依赖启动菜单、BootNext、外置系统盘、Mac、网络、VM、HLE 或新增 EL2 代理。明确记录原厂固件驻留情况。
- [ ] **系统盘**：证实系统内容和可写 Data 均来自内置 NVMe，不是 RAM-only 或仅挂载了内盘。每轮写入独立非敏感测试文件、同步、下一轮校验，确认删除/重命名也持久；无 I/O 超时、挂起或越界写入。
- [ ] **交互**：本人可在 OLED 完成登录、键盘输入、点击/拖动/滚动、打开应用和文件操作；至少一次 30 分钟本地操作无持续黑屏、卡死、异常发热或输入中断。软件合成必须可用，远程桌面不能代替。
- [ ] **安全关机**：外电和电池状态可信，温度与保护可用；合盖行为明确，不假装已支持睡眠；确认关机后不会自行重启、写回完整。未验内放保持静音。
- [ ] **重建**：从声明的公开依赖和允许的本地输入能重建，记录源码、最终产物和测试证据。现有 NixOS 回退及外部救援盘不是测试机首版验收条件。
- [ ] **限制公开**：加速、触屏、声音、无线、待机、加密、原生安全功能及升级逐项写实，未验标未验。若只达 C 级，对外只称“原生实验启动”，不称“首版安装完成”。

## F · 增强与日用资格，另立验收

- [ ] 全 12 核与实际可用内存、亮度、USB 双口、Wi-Fi；Adreno Metal 区分命令成功、正确图像、WindowServer、扫描输出、帧时间与热稳态。有必要时将加速提前到 E。
- [ ] Type Cover 多指、热插拔、反折；触屏和笔分开，蓝牙另验；屏幕熄灭/复亮、双输出、外接坞与电源角色分别验收。
- [ ] 在保护链确证后再评估 FullIO 对应实现，麦克风测试另需同意。视频、相机、传感器、NPU 分步，不能按 Yoga 功能表直接打勾。
- [ ] 睡眠唤醒只在机主在场另约；先确保存储、图形、输入、网络和温度恢复，再做匹配条件的离电长夜。参考 NixOS 裸机目标先 ≤2.4 Wh/8 h，再 ≤1.6 Wh/8 h，不用短时驻留率外推。
- [ ] 实测一个候选更新、回退和恢复周期，再讨论日用；未验证的安全能力、更新和备份不能以可用桌面替代。
