# Surface Pro 11 Denali — 现场联调

**P2 实机观察及返回已确认。不要按旧版手册清盘、写 ESP、改启动变量或运行 drain。**

## 已观察到的结果

机主提供的 [P2 屏幕记录](evidence/p2-denali-screen.json) 显示 `P2 OBSERVED`、`P2 MSE/BME=1111 BAR=64 PF=0`、`DENALI-P2 DONE`。可定位的 PCI I/O 句柄中，根端口和三星 NVMe 身份检查通过，二者的内存解码与总线主控均开启。端点 BAR0 为 64 位、不可预取。发现阶段会跳过定位失败的句柄，未证明枚举完整。

本次为 `pci_visible.py` 生成的约 15 秒停留版，不是标准压缩包。`DONE` 在停留和返回之前打印。机主已确认随后回到 UEFI，手动调整 USB 启动顺序后进入 NixOS。无需重跑。

[DenaliShadow 尾部对照版](evidence/denali-shadow-field-tail-compare.json) 已在实机报告 `projection accepted; no EBS`，投影窗口 6 GiB，含 1,548,280 个尾部页。`Aborted` 是刻意保留固件的返回状态。机主另行确认等待结束后回到 UniXNU 菜单，随后强制关机才回到 NixOS；这不证明存在正常退出菜单的路径。旧严格版的 [stage=112 拒绝](evidence/denali-shadow-field-tail-counts.json) 仍保留。两者都未退出启动服务或运行 XNU。

下一次由 Surface 上的 NixOS 更新外接 U 盘，Mac 保留构建产物。每次重新核对 USB 总线、可移除属性、Cruzer Force、30,765,219,840 字节、FAT32 卷 DENALIP2 和原 EFI 摘要；不固定设备名，缺失或不唯一时停止。只替换探针文件，卸载后只读回验。不写内置 NVMe。

## 当前 U 盘：XNU VM stages - batch test

[批量短码版](evidence/denali-status-batch-usb.json) 已在 Mac 更新并只读回验，未改内盘。选择该菜单项，确认后见 `XNU ENTRY: M within 30s` 再短按 M。画面稳定后只拍一张全屏照，不数格：左上短码 `Snnn` 是最后成功画出的阶段（按执行时序），`Ennn` 是独立保留的首次同步异常分类。短码不亮也拍全屏，旧方格仅供回验。当前七格 TCG 回归不是短码的实机验收。停驻后长按电源关机。

## 前一版：XNU full VM - batch test

[TCG 两次验证](evidence/denali-vm-display-tcg.json)。`tools/denali_entry.py "$W" --vm-display-tcg`、`tools/denali_vm_tcg.py "$W" BUILD --display`、`tools/denali_vm_live.py BUILD CAPTURE PREVIOUS_ADT`。`VmDisplay.efi` `24daf863…`、`vm.macho` `5fa20a21…`、ADT、TrustCache 和配置均已卸载后只读回验。旧配置保留为 `BOUND01.BAK`。

选择 `XNU full VM - batch test`，菜单确认后看到 `XNU ENTRY: M within 30s` 再按 M。预期右下绿块和左上两个白方块。第一白块在启动翻译边界及前置初始化通过后、`arm_vm_init` 前出现；第二白块表示 `arm_vm_init` 返回、正式 TTBR1 和首批分配界限已核对，且暂时建立的显示映射能写。随后尝试恢复 TTBR0 并停驻；白块不能单独证明恢复已经发生。[实机报告仅左白一绿](evidence/denali-vm-display-live.json)。黑区不是独立阶段码。尚不能区分 VM 内停驻、返回检查拒绝或屏幕标记失败，不用重跑本版。齐全报“两白一绿”，缺块时记录数量或拒绝信息。不访问内盘，不测试 IRQ 或用户态。停驻后长按电源关机。

## 前一版：XNU pre-VM bounds - batch test

`tools/denali_entry.py "$W" --prevm-bounds`、`tools/denali_prevm_bounds.py "$W" BUILD`、`tools/denali_prevm_bounds_live.py BUILD CAPTURE PREVIOUS_ADT`。新 ADT 仅将 `/chosen/dram-size` 从 6 GiB 改为 6 GiB + 16 KiB，描述包含完整管理窗口的最小高 RAM 范围。仍只声明 6 GiB 管理窗口，不映射或分配窗口前 16 KiB。两次 TCG 用 virt ADT；新 Denali ADT 系独立宿主转换而非 TCG 运行结果，见 [记录](evidence/denali-prevm-bounds-tcg.json)。USB `PreVmBounds.efi` `a2a78278…`、`bounds.macho` `2a04006c…`、更正 ADT `26f33c54…`、TrustCache 和配置均卸载后只读回验；旧配置备份 `PREVM01.BAK`。[机主报告八白一绿](evidence/denali-prevm-bounds-live.json)，记录为口述实机通过，无需补拍。

选择 `XNU pre-VM bounds - batch test`，菜单确认后见 `XNU ENTRY: M within 30s` 才按 M。右下绿块之外，左上预计共 **八个白方块**，从左到右分别为：MMU 前准备、前期 PE、拓扑、引导线程与递增计数器、早期启动与 timer-call、引导处理器、DRAM 范围、4 KiB 页粒度与分配顶。仍停在 `arm_vm_init` 之前，不访问 NVMe。报告数量即可；若缺块、空隙或回菜单，再记录画面。

## 前一版：XNU pre-VM batch - terminal test

`tools/denali_entry.py "$W" --prevm`、`tools/denali_prevm_tcg.py "$W" BUILD`、`tools/denali_rebase_live.py BUILD CAPTURE --prevm`。[两轮 TCG](evidence/denali-prevm-tcg.json)的四个内核里程碑均通过。已卸载后只读回验 `PreVm.efi` `2f313139…`、`prevm.macho` `f8ea0c67…`、ADT、TrustCache 和新配置；上一配置备份 `PLAT01.BAK`。[实机仅见四白块](evidence/denali-prevm-live.json)，机主确认右下绿块。实际读取计数器通过，第五标记缺失；6 GiB ADT 描述与偏移 16 KiB 的 6 GiB 窗口不相容。无需重跑此版。

从 USB 选择 `XNU pre-VM batch - terminal test`，确认菜单，看到 `XNU ENTRY: M within 30s` 后按一次 M。右下绿块仍代表加载器交接。**左上从左往右共五个白方块**：MMU 切换前准备、启动参数副本与前期 PE、单核拓扑、引导线程与早期计时器（实际读到 19.2 MHz 和递增的 CNTVCT）、引导处理器与 DRAM 边界检查。最后停在 `arm_vm_init` 前；不是 VM 初始化、计时中断或内盘测试。标记齐全可直接口述数量，无需拍照。若只有部分标记或返回菜单，记录最后标记／拒绝行。停驻后长按电源关机。

## 前一版：XNU pre-VM platform init - terminal test

`tools/denali_entry.py "$W" --platform`、`tools/denali_platform_tcg.py "$W" BUILD` 和 `tools/denali_rebase_live.py BUILD CAPTURE --platform` 复现本轮。[TCG 两次运行](evidence/denali-platform-tcg.json)验证复制和前期 Platform Expert 路径。`Platform.efi` `6f25c547…`、`platform.macho` `0fc6192a…`、ADT、TrustCache 和配置均卸载后只读回验，旧配置备份 `REBASE01.BAK`。驱动检查新入口和实际加载的 C 诊断与相关函数。[机主现场确认标记齐全](evidence/denali-platform-live.json)，未要求补拍，记录为口述实机通过。无需重跑。

选择 `XNU pre-VM platform init - terminal test`，菜单确认并见 `XNU ENTRY: M within 30s` 后按 M。预期右下绿块、左上白方块加 **十四条**白色竖条。十四条表示原版 `PE_init_platform(FALSE)` 返回、启动参数独立副本及 PE 记录匹配、从 ADT 读到 CPU0 的 19.2 MHz 时基属性。不是硬件定时器、中断、完整页表、内盘或用户态测试。拍全屏后长按电源关机；若只见部分标记或返回菜单，仍记录原画面。

## 前一版：XNU collection relocation - terminal test

`tools/denali_rebase_live.py BUILD CAPTURE` 绑定 [TCG 验过的零 slide 重定位版](evidence/denali-rebase-tcg.json)。实机入口 `0x884b97488`，退出前核对新首核代码、TTBR0 帮助函数和 `arm_init`／重定位／`PE_set_kc_header` 实际加载副本。`Rebase.efi` `b227965b…`、`rebase.macho` `8b52ba71…`、ADT、TrustCache 及配置已卸载后只读回验，前一版配置为 `CENTRY01.BAK`。内盘未动。[实机已通过](evidence/denali-rebase-live.json)，照片同时显示右下绿块、左上白方块和十二条白色竖条。无需重跑。

选择 `XNU collection relocation - terminal test`，菜单确认并见 `XNU ENTRY: M within 30s` 后按 M。拍全屏，记录右下绿块、左上白方块及 **十二条白色竖条**。十二条只在原版集合重定位例程返回、核对零 slide 和集合上下界后绘出。测试随后主动停驻，不进入启动参数复制或平台初始化；拍完长按电源关机。若只有部分标记或发生返回，保留原画面。

## 前一版：XNU arm_init entry - terminal test

`tools/denali_c_entry_live.py BUILD CAPTURE` 绑定 [TCG 验过的 C 入口](evidence/denali-c-entry-tcg.json)。实机入口改为 `0x884b96488`，头部分配和 boot_args 地址不变。驱动在交接前验证已加载的入口汇编、TTBR0 帮助函数、`arm_init` 函数体、两个 Mach-O 头字段及相关页属性。转换后 `CEntry.efi` `9c7b6d1a…` 和 `centry.macho` `bc7ec062…` 连同 ADT、TrustCache 和配置已只读回验，旧配置保留为 `MMU01.BAK`。[实机已通过](evidence/denali-c-entry-live.json)：照片同时显示右下绿块、左上白方块及十条竖条。背景菜单为保留画面，不代表回到固件。无需重跑。

选择 `XNU arm_init entry - terminal test`，菜单确认后看到 `XNU ENTRY: M within 30s` 才按 M。拍摄全屏：右下绿块是加载器，左上白方块是 MMU 开启前标记，**十条白色竖条**才表示高地址切换、双栈短读写及 `arm_init` 内两个 Mach-O 头读取和检查通过。测试刻意停在集合重定位之前；拍完长按电源关机。部分标记不作成功解释。如果返回菜单，拍下拒绝原因。内盘与固件启动项不在本次操作范围。

## 前一版：XNU MMU + stacks - terminal test

`tools/denali_entry.py "$W" --mmu` 独立生成 `denali-mmu`；`tools/denali_mmu_tcg.py "$W" BUILD` 做 [TCG 验证](evidence/denali-mmu-tcg.json)，`tools/denali_entry_live.py BUILD CAPTURE --mmu` 链接专用实机驱动。USB `Mmu.efi` `6553e7ce…`、`mmu.macho` `15efb783…`、单核 ADT、TrustCache 和配置卸载后只读回验，旧配置 `TABLES01.BAK`。[实机已通过](evidence/denali-mmu-live.json)，无需重跑。照片可见绿块、白方块及八条白色竖条。仅证明本诊断映射下的高虚拟地址执行、启动参数读取及双栈短读写；未进入 `arm_init`。

手动选择新项，菜单确认后看到 `XNU ENTRY: M within 30s` 才按 M。右下绿块来自加载器；左上小白方块在 MMU 开启前写入，右边**八条白色竖条**表示已到高虚拟地址、读虚拟启动参数并通过两栈各 16 字节写读。拍全屏；中途黑屏或仅部分标记不推断具体失败点。停驻后需长按电源关机。

本版在核对启动表后仅保留头部内 68 个完整块 `[0x880200000,0x888a00000)` 的两套映射，不保留头部之前的 16 KiB 或尾部映射。末张空闲表为显示第 64 至 127 行建立不可执行的设备别名。这是终止型诊断，不是通用页表策略，不调用 `arm_init`。

## 前一版：XNU bootstrap tables - terminal test

`tools/denali_entry.py "$W" --tables` 构建独立 `denali-tables`，`tools/denali_tables_tcg.py "$W" BUILD` 做 [TCG 验证](evidence/denali-tables-tcg.json)，`tools/denali_entry_live.py BUILD CAPTURE --tables` 链接对应驱动。`Tables.efi` `6923e392…`、`tables.macho` `994253e1…`、单核 ADT、TrustCache 和配置已卸载后只读回验，原配置备份 `FIRST01.BAK`。[实机六条竖条及右下绿块已确认](evidence/denali-tables-live.json)，无需重跑。菜单残影不代表返回固件。

选择新菜单项并确认，看到 `XNU ENTRY: M within 30s` 后单按 M。预期右下绿色小块、左上靠内**六条**白色竖条，拍摄全屏，停驻时长按电源关机。若只见绿块，不能确定停在哪条检查。若返回菜单，记录拒绝行。

六条标记要求两个栈指针和 LR 符合预期，并从 16 页池中核对两套映射各 3,072 个 2 MiB 描述符。未通过栈读写或实际地址转换来验证。该轮刻意在 MMU 开启前停驻。块向下对齐使映射覆盖 `[0x880000000,0xa00000000)`，与声明窗口首尾相差 16 KiB；映射不授予内存所有权，后续启用前需单独处理边界及排除区。

## 前一版：XNU first CPU - terminal test

独立 `denali-entry` 只替换原 C2 链接清单中的 `start.o`，对照重编未修改对象逐字节一致。`tools/denali_entry.py "$W"` 构建，`tools/denali_entry_tcg.py "$W" BUILD` 做 [TCG 检查](evidence/denali-entry-tcg.json)，`tools/denali_entry_live.py BUILD CAPTURE` 链接实机驱动。相较原 C2 多 16 KiB。`FirstCpu.efi` `03b10bd8…`、`first.macho` `1d4eceef…`、单核 ADT、TrustCache 和配置已卸载后重挂只读核对，上一配置备份 `C2DRY01.BAK`。[实机已通过](evidence/denali-entry-live.json)，无需重跑。机主分别拍到右下绿块和左上四条白色竖条。结合实测参数地址 `0x888808000`、入口 `0x884b97488` 和该版代码路径，确认插桩 XNU 已到达 `_start_first_cpu` 内部诊断点。未验证异常处理、栈、页表、MMU 开启或 `arm_init`。

选 `XNU first CPU - terminal test` 并按菜单确认。只有看到 `XNU ENTRY: M within 30s` 后单按 M 才尝试真正退出启动服务。右下绿色块是加载器；左上靠内的四条白色竖条才是 XNU `_start_first_cpu` 设置 VBAR 并读取启动参数后的诊断标记。拍摄全屏。该版本刻意停在栈和页表初始化之前，不进入 `arm_init`，停驻后需长按电源关机。若拒绝，记录最后各行。不要拿未插桩内核或旧配置替代。

## 上一版：C2Dry（真实内核文件，仅复制并返回）

`tools/denali_c2_layout.py "$W"` 用原版解析和布局函数交叉核对 [C2 布局](evidence/denali-c2-layout.json)，基址仅为假设。`tools/denali_c2_dry.py "$W"` 单独构建不链接交接汇编的驱动。USB 卸载后重挂只读核对 C2Dry.efi `c7826279…`、C2 内核、TrustCache、单核 ADT 与配置 `ba2ab6fa…`；旧配置备份 `LIVE01.BAK`，旧驱动未列入新配置。

[C2Dry 实机通过](evidence/denali-c2-dry.json)，无需重跑。实际入口 `0x884b97488`、参数 `0x888804000` 和分配头部 `0xe874000` 与宿主布局一致。59,508 页头部加上投影的 1,513,356 个尾部页恰为 6 GiB。成功仅表示通过复制、布局、投影和释放检查，页保护仅采样头部首尾两页。不执行内核，不调用 EBS；TrustCache 结构和副本核对不等于启动授权。

## 前一版：MarkerLive（真正尝试退出启动服务，非 XNU）

`tools/marker_live.py` 独立构建。USB 上旧菜单名称未变，驱动已换为 `cfac2c721c32f743d47a81e984af70acd475e2c95fc663bb9d9fecbd2c37c566`，上一版备份 `SHADOW08.BAK`。卸载后重新只读核对了五个文件和备份。[实机已通过](evidence/denali-marker-live.json)，无需重跑。机主两张照片分别显示右下绿色方块、左上棋盘格；结合已核对的驱动和载荷路径，确认真实 EBS 成功后到达 EL1、MMU 和指令/数据缓存关闭的合成入口，并完成可见帧缓冲写入。没有测到退出重试次数，也不是 XNU 执行证据。

选项启动后见 `MARKER LIVE: M within 30s` 才单按 M。超时或其他键取消；`MARKER ARMED` 只表明确认，仍可能在最后检查拒绝。第一次真实 EBS 尝试后不再回菜单。拍摄全屏：右下绿色小块标记 DarwinEnter，左上 64×64 棋盘格才是独立载荷标记。黑屏或仅有旧文字也请记录，不凭停驻推断成功。拍完若停驻，长按电源关机，再回内置 NixOS。不要重复启动来代替记录。

## 历史：单核合成交接演练（仅返回）

`tools/denali_shadow.py --rehearse-marker --keep` 生成 MarkerDry.dll。转换后的驱动 `89b153bb…` 和合成载荷 `3a9a8841…` 已在 USB 卸载后重新只读挂载核对，旧文件备份为 `SHADOW07.BAK`、`INERT01.BAK`。沿用原菜单和路径，注意 `inert-shadow.macho` 现在包含可执行标记，**不再是空入口**。仅供 MarkerDry 和 MarkerLive 使用。驱动对原始文件和加载副本逐字节比较；不会跳转。它用真实 GetMemoryMap 和本地模拟退出回调，预期 `MARKER-DRY accepted=1 simulated=2 gate=2; no EBS or jump` 后回菜单。机主照片已核对该行，见 `evidence/denali-marker-dry.json`。演练通过；照片未覆盖返回菜单，两个退出结果都是模拟值。

`tools/handoff_pixels.py` 已在 TCG 的 RELEASE 启动链中以串口和逐像素截图核对 `ExitBootServices` 后的棋盘格。`tools/denali_handoff_marker.py` 则只生成与其共享画图代码的 Denali 合成 Mach-O；原版解析器验过头部和入口。后者要求本机已观察的 boot_args 地址、6 GiB 声明和 OLED 几何，不访问串口，不是 XNU。两者均不能从屏幕上的原版预交接绿块推断载荷已经执行。

宿主测试覆盖最终取图、密钥重试、头部与 GOP 范围、确认按键和终止分支。MarkerLive 使用实测布局，DarwinEnter 只对已分配的头部做缓存维护，不接管尾部。模拟测试和驱动链接均不能证明实机 EBS、显示保持或 DMA 归属。

## 尚不能执行的步骤

- 旧 `pci_drain.c` 从 PCIe 配置空间读取链路字段，不是 NVMe BAR0 的 CSTS。不得把 `DRAINED` 当作控制器排空或固件退权。旧现场 EFI 导出和新 U 盘包生成已禁用；现有归档仅供历史验证，不可刷写。真实接管仍须独立证明旧队列停止、DMA 排空、旧映射失效与新域独占；任何单一状态或 TCG 对照都不能替代。
- DenaliShadow 是独立的内存诊断，不是系统引导器。对照版接纳的是描述符能力组合，不证明活跃页属性、跨 EBS 之后的页归属或能执行内核。
- `install_acceptance.py` 的离线计划通过不代表具备安装条件。`install_gpt_plan.py` 只读回本地稀疏镜像，不核验实盘（默认仍为历史示例；`--denali-geometry` 已按实测 2,000,409,264 个 512 字节扇区生成并验回稀疏镜像，不代表当前设备身份或清盘授权）；`boot_default_plan.py` 不读写固件。旧 ESP 计划缺 DarwinBoot，而且不能按真实长名取回侧件。[独立新 ESP 路径候选](evidence/denali-install-esp-paths-tcg.json) 已由 `tools/esp_install_paths.py --tcg-menu` 按实际六个路径回验，并在只读 FAT32 的固定 TCG 中启动原 DarwinBoot 驱动、停在手动菜单；它没有合格根，也不替换旧镜像。`python3 -Bu tools/install_nvme_rehearsal.py --tcg-menu` 再将回验过的 ESP 放入按实测几何生成的私有 GPT 稀疏镜像，[模拟 NVMe 冷启](evidence/denali-install-nvme-menu-tcg.json) 用全新 EDK2 变量、全盘只读，无按键找到 ESP 并停在手动菜单；未选择启动项，未初始化 APFS。合成 Data 常规文件为空，APFS 角色只是声明。原根认证仍为 `EAUTH=80`。
- 在真实设备交接、合格系统根、持久 Data 及安装流程获验证之前，不执行内盘迁移。原厂默认内置冷启、独立登录和可操作桌面仍未验证。
