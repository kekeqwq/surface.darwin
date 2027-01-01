# Surface Pro 11 原生 macOS 27.3.1 · Denali 实机进展

**2026-12-31 · Surface Pro 11，X1E-80-100，16 GiB，OLED，三星 1 TB。** [Z16 实机](evidence/denali-26c91-z16-live.json)在 S237 停止：AppleImage4 报告加密失败，软件 AES 驱动以 `kIOReturnUnsupported` 拒绝了 nonce selector `0x8a4` 的请求。Z17 按 [Yoga Slim 7x 基线](https://github.com/sqlsec/Snapdragon-Hackintosh/blob/4ac64ecb6275aeca0fb3bb65794f5ee7889ba305/tools/stage1-kc/native-aes/X1ESoftwareAES.cpp)替换驱动后，[实机](evidence/denali-26c91-z17-live.json)停在 S240：驱动接口自检失败（KAT 通过、INTERFACE 失败），服务未注册，AppleImage4 无限等待 AES 服务。修正自检后，[Z18 实机](evidence/denali-26c91-z18-live.json)确认软件 AES 服务注册成功（AES / KAT / INTERFACE / REGISTER = 1/1/1/1），AppleImage4 与 Image4 推进到第 2 阶段，PID 1 进入用户态完成 0x164 次 launch 调用与 0x1A3 次系统调用（最后查询 `kern.dyld_flags`），随后在 `_pmap_enter_options_internal+0xa58` 因非法 VA 映射 panic（`CALL 04B7BE5C FORMAT 0022D6F6`）。[Z19 实机](evidence/denali-26c91-z19-live.json)给出该 panic 的参数：`MAP VA 00000073FA000000 PMAP FFFFFFF4D7AC06A0 U HIGH`；[Z20 实机](evidence/denali-26c91-z20-live.json)进一步显示 `MAP VA 0000007AD2000000 PMAP FFFFFFF771C52B78 U MAX 0000004000000000 HIGH`：用户 pmap 上限 256 GiB（38 位），非法 VA 远超上限；调用链为空是因为保存的 LR 仅按 48 位掩码、arm64e PAC 位未去除（真实返回地址 `0xfffffff00c28a664` = `_panic+0x3c` 被读成 `0x0000E6F00C28A664`）。Z21 对保存的 LR 先用 `__builtin_ptrauth_strip(ptr, 0)`（XPACI）去签名再比较内核文本范围，[实机](evidence/denali-26c91-z21-live.json)给出完整调用链：`_fleh_synchronous → _sleh_synchronous → _handle_user_abort → _vm_fault$XNU_INTERNAL → _vm_fault_internal → _vm_fault_pmap_enter_with_object_lock → _pmap_enter_options_check → _pmap_enter_options_addr → _pmap_enter_options_internal+0xa58`，即普通用户态 EL0 同步缺页；非法 VA `0x0000007BFC000000`（约 496 GiB，落在 libmalloc xzone 的 455–512 GiB 区间），而用户 pmap 上限仅 256 GiB（38 位，`T0SZ_BOOT=26`）。Z22 为所有非内核 pmap 启用 39 位用户地址空间（`pmap_pt_attr_4k_39`，上限 512 GiB，`TCR_EL1.T0SZ` 在加载用户 TTBR0 前切到 25，内核 pmap 与 TTBR1 不变），[Z22 实机](evidence/denali-26c91-z22-live.json)确认 pmap 非法 VA panic 不再出现、`bsd_init()` 已返回（S237 BSD INIT COMPLETE，APFS SEEN/FOUND 0xFF、COUNT 0x5D，`init_stage`=1），随后内核在 `_ipc_kobject_dealloc_port_and_unlock+0xd0` 的 `autda x16, x17`（内联 `ipc_kobject_get_raw(port, type)` 认证 `port->ip_kobject`）发生内核态 PAC 认证失败（`FAULT PC 049885D0 LR 04988664 ESR 72000002`，EC 0x1C `ESR_EC_PAC_FAIL`、key ASDA）。Z23 保留全部 Z22 改动，只在 panic 钩子中追加故障寄存器与去签名帧链显示，[Z23 实机](evidence/denali-26c91-z23-live.json)（IMG_0345）捕获到故障操作数：`FAULT PC 049887A8 LR 0498887C ESR 72000002` 位于 `_ipc_kobject_disable_locked+0x38` 的 `autda x16, x17`（认证端口 `iol_pointer`），端口为 `IKOT_TASK_CONTROL`（x1=0x11、`io_bits` 0x00010211、状态 `IN_SPACE_IMMOVABLE`、label 锁已置位），判别式 `x8`=0x63CE=0x211+0x61BD 与端口地址一致，但槽内原始指针为 `0x0012C54000000000`（低 32 位为 0，既非签名 NULL 也非规范内核地址）；调用链 `__mac_execve+0x31C`（`exit_with_error` 的 `task_terminate_internal(new_task)`）→ `task_terminate_internal` → `ipc_task_disable` → `ipc_kobject_disable` → `ipc_kobject_disable_locked` 表明 `/sbin/launchd`（attempt 1）exec 返回了错误，错误清理在记录 errno 前就 PAC 失败。Z24 在 `exit_with_error` 记录 errno（INFO `0x6000xxxx`，标签 `EXEC FAIL ERRNO`），重新编译 `ipc_kobject.c` 让 kobject 端口回收路径用 `xpacd` 去签名并在 label 指针非规范时就地修复为签名 NULL（不再触发 `autda` 陷阱），第 14 行追加端口高 32 位与去签名后的 label 指针；[Z24 实机](evidence/denali-26c91-z24-live.json)（IMG_0346）确认端口 PAC 陷阱不再出现，启动越过 `bsd_init()` 进入 PID 1 线程 `bsdinit_task()`（S240 `PID 1 THREAD`，`init_stage`=1，exec 钩子未触发），但调度器 `_stack_alloc_try+0x4C` 的 `autda x16, x17` 在 per-CPU 栈缓存（`_percpu_slot_stack_cache`）上发生新的内核 PAC 失败（`FAULT PC 049CC9F8 ESR 72000002`，判别式 0xCC48 = `stack.next`）：缓存头 `0xF9599000` 低 15 位 0x1000 不是合法栈基址（应为 0x2000），头栈 `stack.next` 槽原始值 `0x000BA7C000000000` 低 32 位为 0，与 Z23 的 `iol_pointer` 同一形态；调用链 `_thread_invoke+0x1DC → _thread_block_reason+0x188 → _thread_preempted_in_kernel+0x1C → _ml_set_interrupts_enabled_with_debug+0xE0 → _Call_continuation+0x60`。Z25 重新编译 `stack.c`：`stack_get_next()` 改用 `xpacd` 去签名并校验栈基址，各链表头先校验、不合法则清空并回退到 `reserved_stack`/新分配，第 13/14 行显示坏头、坏 next 与计数；[Z25 实机](evidence/denali-26c91-z25-live.json)（IMG_0347）确认栈缓存自愈生效：坏头 `0xFFFFFFFA72F79000`（低 15 位 0x1000）在读取 `stack.next` 前被拒绝并清空链表（`STK HDHI FFFFFFFA HDLO 72F79000`，`NXHI/NXLO=0`），启动从 `init_stage` 1 推进到 4（S240 `EXEC ATTEMPT`，`INFO`/`exec_stage` `0x10010000`，launchd 第 1 次尝试 `/sbin/launchd`），随后在闭源 Sandbox/Bastion 路径的 `_bastion_profile_retain_transient+0x30` 的 `autda x16, x17` 发生新的内核 PAC 失败（ESR 72000002，ASDA）：14 帧调用链（`_bsd_ast → _bsdinit_task → load_init_program → mac_execve → exec_mach_imgact → _exec_handle_sugid → _kauth_proc_label_update_execve → MAC cred_label_update_execve → _sb_evaluate_internal → _bastion_profile_retain_transient`）经反汇编 `bl`/`blraa` 逐一核对；`bastion_globals[0]` 原始值 `0x004B30C0_00000000`（高 32 位 `0x004B30C0`、低 32 位为 0，去签名后 `0x00000040_00000000`），而 policy 初始化时写入的是签名 NULL（低 32 位全 0 已是第三次出现于不同子系统）。Z26 保留 Z25 栈缓存自愈，对 `_bastion_profile_retain_transient` 做 post-link 机器码补丁（不执行 `autda`，非陷阱记录槽 0 原始值、`xpacd` 去签名值、`g` 与调用次数到 `denali_bastion_diag[8]` 后走原解锁返回 NULL 分支，信任缓存与内盘只读不变），故障第 14 行显示 `BSN RHI/RLO/SHI/CNT`。[Z26 实机](evidence/denali-26c91-z26-live.json)（IMG_0349，[构建回执](evidence/denali-26c91-z26-build.json)、[介质回执](evidence/denali-26c91-z26-usb.json)）确认 Bastion 补丁完全生效：Bastion 调用 `CNT=0x7D`（125 次）零 PAC 陷阱，launchd 成功 exec `/sbin/launchd` 并进入 EL0 用户态（`S240 INIT EXEC RETURNED`、`INFO=5`、`exec_stage=0x20010000`、`init_stage=5`），用户态轨迹与 Z18–Z21 完全一致（`CALLS=0x164`、`SVC=0x1A3`、`OTHER EC=0x24000379`、16 次 sysctl 且第 16 次返回 0），而 Z22 的 39 位用户 pmap 使 Z21 的非法 VA（约 496 GiB xzone）映射 panic 没有再发生；但 launchd（PID 1）随后终止并触发 `proc_handle_critical_exit`（`bsd/kern/kern_exit.c`）的结构化退出原因 panic：第 1 行 `PANIC CALL 052F1960 FORMAT 00280751` 对应 `_proc_prepareexit.cold.2` 中 `bl _panic_with_options` 的返回地址与格式串 `"%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s"`（`p->p_exit_reason != OS_REASON_NULL` 分支）。监控显示 `PID1 BSD = 0x004A0000`（最后返回的 BSD 系统调用为 `mprotect(74)`、`err=0`，而非进入 `exit(1)` 时会留下的 `0x0001FFFF`），`SPAWN=0`、`REGION=0x01260000`（`shared_region_check_np(294)` 成功），说明 launchd 不是主动调用 BSD `exit(1)` 退出，而是被致命信号/代码签名策略杀死或经 Mach 退出原因路径终止。首次 panic 处理期间又发生二次异常（`fleh_invalid_stack` 无效异常栈嵌套 panic），因 `denali_fault_state` 无 `panic_drawn` 保护而覆盖了第 2–6、13、14 行（第 1 行仍为 PANIC）。`osr_namespace`、`osr_code`、退出状态/信号、`CS_KILLED` 标志与描述字符串未在 Z26 面板显示。Z27 保留 Z26 Bastion 补丁与 Z25 栈缓存自愈，重新编译 `kern_exit.c`，在 `proc_handle_critical_exit` 中对 `p == initproc` 把命名空间、64 位 subcode、`rv`、`csflags`、信号/退出码、进程名与最多 384 字节退出原因描述字符串写入全局数组 `denali_exit_info[64]`（不新增跨模块 `bl`，291 分支与信任缓存不变），并在 `ArmCpu.cpp` 第 2、3–6、7、13–14 行直接以面板字体支持的大写文本显示命名空间/代码/CSF、完整 `DESC1`–`DESC6` 描述与 `RV/GST`；`denali_panic_line` 绘制一次且 `denali_fault_state` 检测到退出信息只重绘这些行后立即返回、`denali_panic_map` 提前返回，防止二次异常再次覆盖退出原因。Z27 已只读写入 SanDisk 并自动弹出（[构建回执](evidence/denali-26c91-z27-build.json)、[介质回执](evidence/denali-26c91-z27-usb.json)）。[Z27 实机](evidence/denali-26c91-z27-live.json)（IMG_0350）确认防覆盖面板完全成功，并给出 launchd 的死因：退出原因 `namespace = 2`（`OS_REASON_SIGNAL`），`subcode = 0xB`（11 = `SIGSEGV` 段错误），`rv = 0xB`（`WTERMSIG = 11`、`WEXITSTATUS = 0`），`DESC` 为 `NONE`（信号原因无 `EXIT_REASON_USER_DESC` 项，`exit_reason_get_string_desc` 返回 NULL 后回退 `"none"`），进程名 `LAUNCHD`；`csflags = 0x22014A01` 中 `CS_KILLED`（`0x01000000`）位为 **0**，`CS_VALID` 与 `CS_SIGNED` 置位（不是代码签名杀死，也不是主动 `exit(1)`）。launchd 用户态轨迹仍停在 Z18–Z21/Z26 的同一点（第 16 次 sysctl `MIB=0x000100A8` 返回 0、`PID1 BSD` 为 `mprotect(74)` 返回 0、`OTHER EC = 0x24000379` 即最后异常 `EC=0x24`（EL0 数据访问异常）、累计非 SVC 异常 `0x379`=889 次，`CALLS`/`SVC` 仅比 Z26 少 1 次），39 位用户 pmap 虽消除了 Z21 的非法 VA panic，但这次用户访问仍以 **SIGSEGV** 告终。`PANIC CALL 052F2500` 为 panic 展开器给到的非调用帧地址（落在 `_exit_with_reason.cold.2` 的 `KERNEL_DEBUG_CONSTANT` 跟踪块内），`FORMAT 00280811` 经全 `__TEXT_EXEC` 扫描仅有唯一引用 `_proc_prepareexit.cold.1+0x68`（`bl _panic_with_options` 在 `0x052F25CC`），唯一确定 panic 就是 `proc_handle_critical_exit` 的有 `exit_reason` 分支。Z28 保留 Z27 防覆盖面板、Z26 Bastion 补丁与 Z25 栈缓存自愈，直接在 `handle_user_abort`（`sleh.c`）用户异常无法被 `vm_fault` 解决即将投递 Mach 异常前记录最后一次与最大地址的 `FAR`（64 位出错地址）、用户 PC、`ESR`（含 `EC`/`ISS` 故障级别与读写位）、`vm_fault` 返回码（`codes[0]`）与计数，并在 `proc_handle_critical_exit` 记录 `uu_exception`/`uu_code`/`uu_subcode` 与 `exit_reason->osr_flags`；已只读写入 SanDisk 并自动弹出（[构建回执](evidence/denali-26c91-z28-build.json)、[介质回执](evidence/denali-26c91-z28-usb.json)），等待实机测试。尚未进入恢复界面或磁盘工具；内盘只读，原分区保留。[现场记录与判断依据](RUNBOOK.md)。

**已通过的实机步骤。** [SSD09](evidence/denali-ssd-r91-live.json) 已在三星盘上完成小范围试写、回读与恢复。[Z05](evidence/denali-26c91-z05-live.json) 通过 [macOS 27.3.1 (26C91)](https://developer.apple.com/news/releases/release-20261221i) 系统快照和 BaseSystem 的两次认证。[Z06](evidence/denali-26c91-z06-live.json) 启动屏幕服务和 Type Cover 总线。[Z07](evidence/denali-26c91-z07-live.json) 已装入 `/sbin/launchd`。[Z12](evidence/denali-26c91-z12-live.json) 观察到容量和块长正确的三星整盘以及 BSD 设备，但 PID 1 在 Image4 查询中等待。[Z14](evidence/denali-26c91-z14-live.json) 读到 Preboot 信息，[Z15](evidence/denali-26c91-z15-live.json) 将启动报错定位到加密失败。

**已按 [Yoga Slim 7x 流程](https://github.com/sqlsec/Snapdragon-Hackintosh/blob/4ac64ecb6275aeca0fb3bb65794f5ee7889ba305/docs/zh-CN/install.md#42-系统盘在-apple-silicon-mac-上制作)制备系统盘。** Apple [VZMacOSInstaller](https://developer.apple.com/documentation/virtualization/vzmacosinstaller) 完成 26C91 安装。[磁盘清单](evidence/denali-26c91-apple.json)确认两份 GPT 一致、主 APFS 中有配对的系统与数据卷、Preboot、一个系统快照以及独立的 iSC 容器。[分块核对](evidence/denali-26c91-yoga-source.json)共需传输 23.19 GiB，重建时还须将标记为全零的范围置零。镜像保存在本地，尚未写入 Surface。Yoga 维护者报告的是从早期版本升级的 26C60。

[系统快照](evidence/denali-26c91-system-snapshot.json)与安装包中 SystemVolume 的根哈希一致，已核对 56,908 个节点和 3,072,119 条目录树记录。此检查只覆盖元数据。实机第一阶段从 [345 MiB 只读缓存](evidence/denali-26c91-first-mount.json) 挂载系统快照。缺少的区段会返回 I/O 错误。

[OS、SystemOS、App](evidence/denali-26c91-images.json) 已逐一核对 Apple 恢复清单。[首次预链接](evidence/denali-26c91.json)缺少的 5 处引用已解决。[新版诊断内核集合](evidence/denali-26c91-linked.json)含 80 个成员，未解析引用和占位实现均为零。

## 早期单核诊断记录

[26C5035r 实机 S146](evidence/denali-match-map-live.json) 比 [S140](evidence/denali-root-loop-live.json) 多完成了根服务注册和平台匹配，ArmCpu 成功映射 GIC。后续 26C91 进展见页首。

**[内盘固件读写通过](evidence/denali-ssd-file-live.json)。** [两遍读取 GPT](evidence/denali-ssd-gpt-live.json) 后，SSD02 在内置 ESP 新建 64 KiB 文件，刷新文件及设备，再次打开核对成功。SSD03 按文件和 FAT 链读回同一批数据，128 个扇区全匹配。照片不能独立证明两次之间完全断电。

**[首次读到 SSD 控制器](evidence/denali-ssd-xnu-live.json)。** IMG_0302 的 S159 显示 PCIe Gen4 ×4、D0，`CC=00460001`，`CSTS` 低五位为 1。根端口未开启总线主控，三星端点已开启。该次只取寄存器值。旧版[三卷模拟记录](evidence/triad-tcg.json)中根认证返回 `EAUTH=80`，不能据此推断 26C91 实机结果。

[SSD05](evidence/denali-ssd-dma-live.json) 取得 EFI 公共缓冲映射和 IORT 路由。[SSD06](evidence/denali-ssd-nvm-live.json) 在核对 NS1 参数时停止。[SSD07a](evidence/denali-ssd-c91-live.json) 已通过固件 NVMe 读盘，16 页合计 64 KiB 内容一致。SSD07b 只显示 `ARMED`。

**[SSD08 · 26C91 实机已到 S159](evidence/denali-ssd-a91-live.json)。** [校正首核边界](evidence/denali-ssd-a91-usb.json)后，IMG_0307 显示已退出固件。XNU 读到 PCIe Gen4 ×4、D0、控制器就绪，两次读取一致，色块 CRC16 为 `d76b`。见[现场记录](RUNBOOK.md)。

**[SSD09 · XNU 原生读写、恢复通过](evidence/denali-ssd-r91-live.json)。** IMG_0308 的 S198 对应 90 条已完成的 NVMe 命令。退出固件后，[XNU](probe/denali_ssd_native.inc) 接管三星内盘，在 `DNA4C75E.BIN` 中试写 4 KiB，刷新并读回，恢复后再次核对整个 64 KiB 文件。控制器停机、桥命令恢复。此次尚未挂载系统卷，也没有验证断电后读回。

**已停用的分片方案。** [27.3.1 的系统文件](evidence/denali-26c91-files.json)来自原始恢复镜像。[4,240,384 个原始块](evidence/denali-26c91-windows.json)已做本地内容校验。[旧分片索引](evidence/denali-26c91-transfer.json)仅供追溯。未向 Surface 写入这些系统卷，不能用它们代替 Apple 安装器生成的卷组。

[前两次](evidence/denali-lock-interval-live.json)[实测](evidence/denali-protection-live.json)都显示 S130。[无盘复现](evidence/denali-hint-tcg.json)发现内层 `__TEXT` 连续页提示位与后续保护调用冲突。保留原内核和 EFI，在[菜单中追加](evidence/denali-hint-usb.json) `use_contiguous_hint=0` 后实机到达 S049。照片无法反推出前两次的故障 PC。

[局部修正版](evidence/denali-text-hint-candidate.json)已[回验 141 项并弹出](evidence/denali-text-hint-usb.json)。[IMG_0290](evidence/denali-text-hint-live.json) 已确认 `text hint` 同样到达 S049。仅调整内层 `__TEXT` 的初始映射，恢复全局缺省值。[无盘逐页核对](evidence/denali-hint-walk-tcg.json)显示三组客体在四个区间内的 9,400 页地址与权限一致。

[pre-match 现场版](evidence/denali-prematch-usb.json)只读回验 146 项后正常弹出，实机到达了[模拟中验证的停点](evidence/denali-prematch-tcg.json)。无需重复运行。后续要先分开核对 ArmCpu 的版本读取与[控制器写入范围](evidence/denali-armcpu-gic-tcg.json)。见[现场记录](RUNBOOK.md)。

**另一路模拟已进入用户态。** 在已备缓存的 Mac 上运行 `bash tools/darwin.sh`，等待 `denali>`，输入 `help`、`df`、`job`、`data`；`:quit` 停止 QEMU。[双核客体实际屏幕](evidence/darwin-screen-tcg.png)来自 `bash tools/darwin.sh --capture`，13 帧中 PID 1 的每行都和串口输出逐像素相符。[Darwin 25.5.0 串口实验](evidence/darwin-console-tcg.json)使用自编 PID 1、只读 HFS+ RAM 根和易失 APFS 测试卷，单核和双核都能交互。不是 Apple launchd 或 macOS 桌面，不能部署。见 [复跑方法](R0.md#可交互-darwin--本机-qemu不能部署)。

**合成盘的持久化。** [隔离存储实验](evidence/darwin-store-tcg.json)已从自编 PID 1 在合成 NVMe 上保存 4096 字节，正常卸载后由新进程读回；错误介质声明零写入。[另一次连续实验](evidence/darwin-cycle-tcg.json)验证了删除后重挂、客体正常关机和同一进程热重启。重启后旧介质声明失效，系统只从 RAM 根运行。另一次[同进程三次热重启](evidence/darwin-roll-tcg.json)中，宿主在每次重启前核验介质并刷新模拟声明，四次都能挂载可写 APFS、运行子进程，最后由客体关机。新一组[同进程可写热重启](evidence/darwin-ticket-tcg.json)改用模拟 PCI 易失 RAM 传递上轮已核验的摘要，无需宿主重写启动文件；[丢失交接状态后](evidence/darwin-ticket-loss-tcg.json)，新进程保留已写盘、拒绝挂载。

**写错与恢复。** [改名后中断](evidence/darwin-barrier-tcg.json)再用新客体[只读重挂](evidence/darwin-recover-ro-tcg.json)，只有额外做过 F_FULLFSYNC 或全局 sync 的两组能按文件名读回内容。另行注入[单次检查点写错误](evidence/darwin-checkpoint-io-tcg.json)后，这两个调用仍返回 0，但[新客体只读挂载](evidence/darwin-checkpoint-ro-tcg.json)都选了旧检查点，找不到文件。

[正常卸载时的写错对照](evidence/darwin-detach-tcg.json)也发现：健康盘和故障盘的卸载都返回 0，控制器都停下了。用新客体只读挂载，只有健康盘能读回文件。[独立模拟版的 PID 1](evidence/darwin-feedback-tcg.json) 现在会另查只读存储状态：健康组读回核验通过，故障组明确提示“持久化未确认”。原卸载返回值未改。**未确认不等于文件已丢失。** [仅最后一次读回失败](evidence/darwin-last-read-tcg.json)时，PID 1 也报告未确认，但新客体能按保存名读回全部 4096 字节和 EOF。

**重启前的检查。** [模拟请求重启](evidence/darwin-restart-gate-tcg.json)时，检查点写错或末次读错都阻止了写权限交接和 RESET，健康组才发出 RESET。另一次[末次 Flush 失败](evidence/darwin-last-flush-tcg.json)后，控制器跳过读回，PID 1 未确认；新客体仍能读出整个文件。[另用原 PID 1 在 Flush 失败后请求重启](evidence/darwin-flush-restart-tcg.json)，XNU 阻止了写权限交接和 RESET，但此时已无法回到控制台。[新版重启预检](evidence/darwin-preflight-tcg.json)在关机前两次拒绝重启，每次之后都能执行 `df`；健康组请求了 RESET，未启动下一轮固件。[另一次连续四轮的原版实验](evidence/darwin-handoff-warm-tcg.json)跟踪了三次热重启后的实际接管。[宿主中断对照](evidence/darwin-handoff-cut-host.json)说明，仅凭交接记录和 PCI 配置无法证明已发出 RESET。这不是掉电测试。**还不能独立冷启恢复可写卷**。

**交接记录和实际重启是两回事。** [无盘 ARM64 实验](evidence/darwin-handoff-el1-tcg.json)在 32 个位置分别停住客体。其中两次 `FINISH` 已返回成功，但都没发出 RESET。另两个客体运行同一份 ELF，都发出 RESET，只有允许复位的那一个再次进入 EL1。[独立的 UEFI → XNU → 合成 NVMe 对照](evidence/darwin-handoff-xnu-tcg.json)也验证了这个区别：两个客体都正常卸载、读回、发布交接记录并进入 HVC 包装函数。一个在最终 HVC 指令执行前中断，另一个才发出 RESET；两者都没有启动下一轮固件。

**重启后是否真的写了盘？** [两份连续双启动记录](evidence/darwin-handoff-chain-get-tcg.json)中，每个 QEMU 进程都完成了一次 RESET，第二轮固件重新启动，XNU 通过 292 次资格读和写围栏。只执行 `df`、`job` 的对照组虽显示 APFS 可写，却没有发出写命令。另一组用 `get` 读回原文件的 4096 字节和 EOF，**首次写发生在随后的卸载中**。这是合成盘热重启，不是冷恢复或实机写入。

**交接状态丢失后，文件仍可能可读。** [六次独立冷启动](evidence/darwin-handoff-cold-tcg.json)覆盖 HVC 前中断、发出 RESET 后未再启动、挂载后未停控制器三种情况。原预检版都拒绝挂载和重启，控制台仍可用。另用宿主提供的匹配声明和只读客体，三次都按文件名读回 4096 字节及 EOF。全程只用合成盘只读副本，未证明能独立恢复写权限。

**旧交接页不能当作冷启动写许可。** [宿主离线对照](evidence/darwin-handoff-retained-host.json)用原日志重建了三个发布时的交接页。即使上次没有发出 RESET，或把已消费的页恢复到消费前，原热启动代码在内存模型中仍会打开写围栏。独立只读版只把摘要用于核对盘面，三次都没有打开围栏。这里没有启动新客体，也没有从断电后读到真实交接页。

[每次启动的熵实验](evidence/darwin-rng-tcg.json)中，模拟 UEFI 随机源在内存中填 256 B 种子，XNU 复制并清零，同进程热重启时无需改 FAT；四种坏输入都在交接前回到菜单。

[系统卷](evidence/OS-volume.json)和 [App、SystemOS](evidence/cryptex.json) 的 4,263,936 个原始块已在宿主验证。OS 的[恢复清单比对](evidence/OS-canonical.json)覆盖 523,781 个目录项和 254,306 个外部文件流，2,038,430 条摘要全部匹配；根目录三项时间不同。OS 仍是未封印的恢复输入，没有快照或卷组。两个辅助卷另有 477,728 条文件哈希通过。独立模拟实验分别读出了 SystemOS 的 dyld 主缓存及 JavaScriptCore plist，并在新进程中读回了正常卸载前写入合成 APFS Data 的文件。尚未把三卷、持久 Data 和用户空间联成正式启动链。

[启动编译与目录核对](evidence/boot-layout.json)确认三个卷的 UUID 正确，内核有 union、firmlink、bindfs 支持，但把它们接入启动的调用未编入。OS 和 SystemOS 有 30 对同路径普通文件，7 对内容不同，包括 3 个 `libsystem_*` 动态库。**选对卷还要选对查找顺序。** 三卷数据来自宿主内存模型。另用[无盘 QEMU 实测联合挂载](evidence/darwin-view-tcg.json)：三个同名库路径上的合成标记都取自上层，只有底层存在的静态程序仍能运行。根 union 下，`statfs64` 把底层文件也报作上层 APFS，不能只靠它判断内容来源。[另一组 Preboot 查找](evidence/darwin-bind-tcg.json)还验证了相对链接、外层联合挂载与内层只读绑定：根上能回退的下层文件，经内层 `/usr` 绑定却返回 ENOENT。两组都没有执行真实库或 dyld。

[单核 EFI 交接](evidence/span-tcg.json)已完成正式采集、独立重放和第二次新跑：三种模拟配置经过 EBS 到达 XNU 根搜索，坏 ADT 在 EBS 前被拒绝并回到无倒计时的 UniXNU 菜单。逐页核对内存排除和静态回收；不是 Surface 的 6 GiB 申请、DMA 或根挂载证据。

**[本轮实测与复跑入口](R0.md)** · [依赖差异表](evidence/r0.tsv) · [任务状态](TODO.md)。已备缓存时用 `bash tools/check.sh --tcg` 复核；加 `--iig-port` 包含独立头文件和 IOKit 编译检查。两者都不访问 Surface。

## 先说结论

**目标是从这台测试机的内盘启动真实 macOS。** 先准备完整系统并确认启动路径。现有 NixOS、LUKS 和 ZFS 保持原状，不在启动诊断中清盘。各项进度以这台 Surface 的实测为准。[同款机器的作者报告](https://github.com/Snapintosh/Snapintosh/pull/17)及[旧的构建与模拟结果](evidence/xnu.json)只供移植参考。

当前分工如下。

1. **安装基线**采用 [Yoga Slim 7x](https://github.com/sqlsec/Snapdragon-Hackintosh/blob/4ac64ecb6275aeca0fb3bb65794f5ee7889ba305/docs/zh-CN/install.md) 的 Apple 安装器、APFS 和 iSC 布局。系统版本固定为 26C91。
2. **Surface 硬件路径**保留已实测的 [UniXNU](https://github.com/UniXNU/UniXNU) 启动链和三星 NVMe 参数。继续以 [SP11 的工程](https://github.com/sa3eedo12/Snapintosh/tree/06f7c2e45fedcbaa53360a42a029e57ac2be236e/unixnu/sp11)为参考。不得照搬 Yoga 的板级地址、序列号和 32 GiB 内存设置。
3. **质量对照：**一加平板看启动失败回退和电源管理，小新平板看原生 Metal 和恢复，小米平板看写入持久性测试，树莓派看实际帧率和不同存储路径。没有一个案例可以替这台机器做验收。

## 什么算首版

目标启动链：**关机 → 原厂 Surface UEFI → 内置 ESP 上的 ARM64 EFI 加载器 → 本机 XNU → 内置 NVMe 上的 macOS 系统和可写 Data → 本地登录、可操作桌面**。全盘由这一套系统及其必要引导、恢复空间使用，不保留 Windows/Linux 日常启动依赖。允许拔掉的救援介质和同一系统的上一版引导文件，不需要 Mac、网络、外接系统盘或启动代理在场。

- 本轮按机主要求只在 Surface 上验证。Mac 用于交叉编译、准备介质、读取实机照片和必要的部署校验。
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
