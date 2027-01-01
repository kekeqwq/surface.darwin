# TODO · Denali 原生 macOS 首版

**更新 2026-12-31 · 安装目标 27.3.1 (26C91)。** [Z07](evidence/denali-26c91-z07-live.json) 在 Surface 实机上观察到恢复系统 PID 1 的用户态系统调用。下一步是进入恢复工具界面，三星内盘保留原分区。[当前实测步骤](RUNBOOK.md)

**首版的终点是原厂 UEFI 默认从内置 NVMe 启动 macOS 单系统。** 需要在断开 U 盘后验证冷启动、桌面操作和 Data 持久读写。

## 当前优先级 · 先进入 Apple 恢复界面，再用磁盘工具清盘

只在 Surface 上验证运行情况。Mac 用于编译、准备 Apple 安装材料、更新介质和判读照片。恢复界面首次启动时先确认内置三星 1 TB 与其他设备能清楚区分。清盘由恢复环境的“磁盘工具”执行，保留独立 U 盘启动入口。

- [x] [IMG_0294](evidence/denali-gic-id-live.json) 显示 GIC ID 终态全绿，三个字为 `00000030 000000d0 016b001f`，互补行与 CRC `b9e9` 一致。ArmCpu 版本判断成立，无须重复。
- [x] [IMG_0296](evidence/denali-ssd-gpt-live.json) 的 `SSD01 READ PASS` 确认固件读取三星 NS1。两遍各 67 扇区一致，主备表 CRC32 `af746724`。此项零写入。
- [x] [IMG_0297](evidence/denali-root-loop-live.json) 的 `S140` 确认 XNU 根工作循环已创建。尚未调用根服务注册。
- [x] [SSD02 与 SSD03](evidence/denali-ssd-file-live.json) 两个实机页面确认文件和设备刷新、重开、独立读取及 128 个扇区匹配。[IMG_0301](evidence/denali-match-map-live.json) 确认根注册返回和单核 GIC 映射成功。
- [x] [IMG_0302](evidence/denali-ssd-xnu-live.json) 已确认 SSD04 在 XNU 到 S159，寄存器读取正常，根端口和硬盘的总线主控状态不同。
- [x] [26C91 的三个真实卷](evidence/denali-26c91-images.json)已核对，内核集合缺少的 5 处引用已[解决](evidence/denali-26c91-linked.json)。[4,240,384 页](evidence/denali-26c91-windows.json)通过本地安装签名和逐页校验。
- [x] [SSD05](evidence/denali-ssd-dma-live.json) 已发现 IORT 段 6 的路由指向 SMMUv3，并观察到本次 64 KiB 公共缓冲区的相同总线地址。该映射已释放。
- [x] [SSD06](evidence/denali-ssd-nvm-live.json) 停在格式判定。[SSD07a](evidence/denali-ssd-c91-live.json) 在同一 NS1 执行 Identify 和 16 页读取。[SSD08](evidence/denali-ssd-a91-live.json) 校正首核边界后确认 26C91 实机 PCIe、NVMe 寄存器访问。
- [x] [SSD09](evidence/denali-ssd-r91-live.json) 退出固件后由 XNU 接管控制器，对测试文件试写、刷新、回读和恢复。[Y91](evidence/denali-26c91-y91-live.json) 重新启动后通过原始数据读回检查。
- [x] [Apple 安装器](evidence/denali-26c91-apple.json) 已制备 26C91 系统盘源镜像。[系统快照](evidence/denali-26c91-system-snapshot.json)与 [BaseSystem](evidence/denali-26c91-recovery.json) 已核对。
- [x] [Z05](evidence/denali-26c91-z05-live.json) 在 Surface 实机完成双重根认证和恢复卷切换。[Z06](evidence/denali-26c91-z06-live.json) 启动显示驱动与键盘总线。[Z07](evidence/denali-26c91-z07-live.json) 观察到 PID 1 进入用户态。
- [x] [Z16](evidence/denali-26c91-z16-live.json) 实机确认阻塞原因：AppleImage4 加密失败，旧软件 AES 驱动拒绝了 nonce selector `0x8a4`。
- [x] [Z17](evidence/denali-26c91-z17-live.json) 实机停在 S240：驱动接口自检失败（KAT 通过、INTERFACE 失败），软件 AES 服务未注册，AppleImage4 无限等待；主机复现确认自检解密了明文而非密文。
- [x] [Z18](evidence/denali-26c91-z18-live.json) 实机确认软件 AES 服务注册成功（AES 1/1/1/1），Image4 推进到第 2 阶段，PID 1 进入用户态后于 `_pmap_enter_options_internal+0xa58` 非法 VA 映射 panic（CALL 04B7BE5C / FORMAT 0022D6F6）。
- [x] [Z19](evidence/denali-26c91-z19-live.json) 实机显示 `MAP VA 00000073FA000000 PMAP FFFFFFF4D7AC06A0 U HIGH`：非法 VA 页对齐、用户 pmap、VA ≥ pmap->max；CHAIN/CHAIN2 为空，原因是栈范围阈值高于 kernel_map 起始地址。
- [x] [Z20](evidence/denali-26c91-z20-live.json) 实机显示 `MAP VA 0000007AD2000000 PMAP FFFFFFF771C52B78 U MAX 0000004000000000 HIGH`：用户 pmap 上限 256 GiB，VA 远超上限；栈范围修正生效（FP/NEXT 为内核栈地址），但 LR 的 arm64e PAC 位未去除，CHAIN 仍为空。
- [x] [Z21](evidence/denali-26c91-z21-live.json) 实机给出完整调用链：用户态 EL0 同步缺页 `_fleh_synchronous → _sleh_synchronous → _handle_user_abort → _vm_fault$XNU_INTERNAL → _vm_fault_internal → _vm_fault_pmap_enter_with_object_lock → _pmap_enter_options_check → _pmap_enter_options_addr → _pmap_enter_options_internal+0xa58`；非法 VA `0x0000007BFC000000`（496 GiB，xzone 455–512 GiB 区间），38 位用户 pmap 上限 256 GiB。
- [x] [Z22](evidence/denali-26c91-z22-live.json) 实机确认 39 位用户 pmap 修复生效：pmap 非法 VA panic 不再出现，`bsd_init()` 返回（S237 BSD INIT COMPLETE，APFS SEEN/FOUND 0xFF、COUNT 0x5D、MEDIA 001CFC61，`init_stage`=1，EXEC/CALLS/SVC 全 0）；随后在 `_ipc_kobject_dealloc_port_and_unlock+0xd0` 的 `autda x16, x17`（内联 `ipc_kobject_get_raw(port, type)` 认证 `port->ip_kobject`）发生内核态 PAC 认证失败（`FAULT PC 049885D0 LR 04988664 ESR 72000002`，EC 0x1C `ESR_EC_PAC_FAIL`、key ASDA）。
- [x] [Z23](evidence/denali-26c91-z23-live.json) 实机（IMG_0345）捕获 PAC 失败操作数与调用帧：`_ipc_kobject_disable_locked+0x38` 的 `autda x16, x17` 认证端口 `iol_pointer`，端口为 `IKOT_TASK_CONTROL`（x1=0x11、`io_bits` 00010211、`IN_SPACE_IMMOVABLE`、label 锁置位），判别式 `x8`=0x63CE 与端口地址一致，但槽内原始指针 `0x0012C54000000000` 低 32 位为 0（非签名 NULL、非规范内核地址）；链 `__mac_execve+0x31C`（`exit_with_error` 的 `task_terminate_internal(new_task)`）→ `task_terminate_internal` → `ipc_task_disable` → `ipc_kobject_disable` → `ipc_kobject_disable_locked`，说明 `/sbin/launchd`（attempt 1）exec 返回错误、清理路径在记录 errno 前 PAC 失败。
- [x] [Z24](evidence/denali-26c91-z24-live.json) 实机（IMG_0346）确认端口 PAC 陷阱不再出现，启动到达 S240 `PID 1 THREAD`（`init_stage`=1，`exec_stage`=0，`bsd_init()` 已返回并进入 `bsdinit_task()`）；随后在 `_stack_alloc_try+0x4C` 的 `autda x16, x17` 发生新的内核 PAC 失败（ESR 72000002，ASDA，判别式 0xCC48 = `stack.next`）：per-CPU 栈缓存头低 32 位 `0xF9599000` 不是合法栈基址（合法基址为 0x2000 mod 0x8000，当前线程 SP 反推 `0x????F940A000` 合法），头栈 `stack.next` 槽原始值 `0x000BA7C000000000` 低 32 位为 0（与 Z23 `iol_pointer` 同一形态）；链 `_stack_alloc_try+0x4C ← _thread_invoke+0x1DC ← _thread_block_reason+0x188 ← _thread_preempted_in_kernel+0x1C ← _ml_set_interrupts_enabled_with_debug+0xE0 ← _Call_continuation+0x60`。
- [x] [Z25](evidence/denali-26c91-z25-live.json) 实机（IMG_0347）确认栈缓存自愈生效：坏头 `0xFFFFFFFA72F79000`（低 15 位 0x1000）在读 `stack.next` 前被拒绝并清空链表（`STK HDHI FFFFFFFA HDLO 72F79000`、`NXHI/NXLO=0`），避开 `_stack_alloc_try` PAC 陷阱；启动推进到 `init_stage`=4、launchd attempt 1 `/sbin/launchd`（S240 `EXEC ATTEMPT`，`INFO`/`exec_stage` 0x10010000）；随后在闭源 `_bastion_profile_retain_transient+0x30`（`PC 045D61D4`）的 `autda x16, x17` 发生内核 PAC 失败（ESR 72000002，ASDA），`bastion_globals[0]` 原始值 `0x004B30C0_00000000`（初始化预期为签名 NULL，`xpacd` 后为 `0x00000040_00000000`）；14 帧链经 `bl`/`blraa` 核对（`_sb_evaluate_internal` → `_hook_cred_label_update_execve` → `_mac_cred_label_update_execve` → `kauth` → `_exec_handle_sugid` → `_exec_mach_imgact` → `_exec_activate_image` → `__mac_execve` → `load_init_program` → `_bsdinit_task`）。第三次出现低 32 位清零、仅 bit 38 置位的指针槽损坏（Z23 `0x0012C540_00000000`、Z24 `0x000BA7C0_00000000`、本次 `0x004B30C0_00000000`）。
- [x] [Z26](evidence/denali-26c91-z26-live.json) 实机（IMG_0349）确认 Bastion 非陷阱补丁生效（`BSN CNT=0x7D` 125 次无 PAC 陷阱，槽 0 原始 `0x0039E740_00000000`、去签名高 32 `0x00000040`），launchd 成功 exec 进入 EL0（`S240 INIT EXEC RETURNED`、`INFO=5`、`exec_stage=0x20010000`、`PID1/STG=5`），轨迹与 Z18–Z21 相同（`CALLS=0x164`、`SVC=0x1A3`、`OTHER EC=0x24000379`、`QUERIES=16`）且 39 位用户 pmap 避免了 Z21 的非法 VA panic；随后 launchd 异常终止触发 `proc_handle_critical_exit` 退出原因 panic（`PANIC CALL 052F1960 FORMAT 00280751`，`p_exit_reason != NULL`），`PID1 BSD=0x004A0000`（`mprotect(74)` 返回 0，非 BSD `exit(1)`），提示信号/代码签名或 Mach 原因终止；二次 `fleh_invalid_stack` 异常因 `denali_fault_state` 无 `panic_drawn` 保护覆盖了第 2–6/13/14 行。
- [x] [Z27](evidence/denali-26c91-z27-live.json) 实机（IMG_0350）确认防覆盖面板完全生效并读出 launchd 死因：退出原因 namespace **2（`OS_REASON_SIGNAL`）**、subcode **11（`SIGSEGV`）**、`rv=0xB`（`WTERMSIG=11`）、`DESC1` 为 `NONE`（信号原因无 `EXIT_REASON_USER_DESC`）、进程名 `LAUNCHD`；`csflags=0x22014A01` 的 `CS_KILLED` 位为 **0**（非代码签名杀死），`PID1 BSD=0x004A0000`（非 `exit(1)`）。用户态轨迹仍停在 sysctl #16（`MIB=0x000100A8`）返回后、`other_count=889`、`last_ec=0x24`（EL0 数据异常）处，39 位 pmap 避免了 Z21 的非法 VA panic，但该内存访问仍以 SIGSEGV 失败。`FORMAT 00280811` 唯一引用确认 panic 在 `proc_handle_critical_exit` 的 `p_exit_reason != NULL` 分支（`PANIC CALL 052F2500` 为展开器取到的 `_exit_with_reason.cold.2` 跟踪块非调用地址）。
- [x] [Z28 实机](evidence/denali-26c91-z28-live.json)（IMG_0352，[构建回执](evidence/denali-26c91-z28-build.json)、[介质回执](evidence/denali-26c91-z28-usb.json)）：launchd 未退出（退出 magic=0），在 16 次 sysctl 与 `access(33)` 返回 `ENOENT`（`PID1 BSD=0x00210002`）后发起 Mach 调用，于 `_mach_syscall → _ipc_port_copyout_send → _ipc_object_copyout → _ipc_port_lock_check_aligned+0x54` 执行 `autda x16, x17` 认证 `IKOT_HOST_PRIV`（`io_bits=0x219`、`IN_SPACE_IMMOVABLE`）端口的 `iol_pointer`，触发 DA 密钥 FPAC 内核 panic（`PC 0495B118`、`LR 0495B154`、`ESR 72000002`）。`iol_pointer = 0x007BE440_00000000`（低 38 位地址为 0 的**已签名 NULL**），盐 `X8=0x63D6=0x61BD+0x219`。轨迹 `CALLS=0x153`、`SVC=0x174`、`OTHER EC=0x24000201`，Bastion `CNT=0x7B`。
- [x] 根因统一诊断：Z22 在首个用户 pmap 激活时才把 `TCR_EL1.T0SZ` 从 26 切到 25 且永不恢复；数据指针 PAC 对 NULL/低半区地址按 `T0SZ` 定位 PAC 字段。Z25 实测 `xpacd(0x004B30C0_00000000)=0x00000040_00000000`（只清 `[63:39]`、保留 bit 38）证明运行期 PAC 位宽已为 25 位（39 位地址）。Z23 `iol_pointer`、Z24 `stack.next`、Z25 `bastion[0]`、Z28 `iol_pointer` 四个值全是 `T0SZ=26` 下合法签名的 NULL（26 位 PAC 在 `[63:38]`，最低位落在 bit 38 且均观测为 1），切到 `T0SZ=25` 后被 `AUTDA` 误判失败；IA 代码返回指针走不变的 `T1SZ=26` 故不受影响（修正此前“低 32 位被清零的随机内存损坏”猜测）。
- [x] Z29 首版（未上机即被取代）：完成 `pmap_init` 提前固定 `T0SZ=25` 与 `pacda` 自测、内核故障 PAC 面板构建并一度只读写入 U 盘（[Z29 介质回执](evidence/denali-26c91-z29-usb.json)，已弹出）；随后机器码核验发现 Apple clang 把内联汇编里的 `;` 当注释起始符，导致 `isb/dsb` 被丢弃。为免同标签覆盖 U 盘缓存歧义，改用 Z30 重新编号，不在 Surface 上运行 Z29。
- [x] [Z30 已构建并只读写入 U 盘](evidence/denali-26c91-z30-build.json)（内核 sha256 `3bdcb8d2…`，bundle `boot-qrxmviy4`）：修复内联汇编换行分隔并在 `verify()` 中断言 `pmap.o`/`ArmCpu.o` 的 `msr` 后紧跟 `isb`、`pacda` 与 `dsb` 齐全；在 `pmap_init` 最开头（任何 zone/IPC label/栈缓存/策略签名之前）固定 `T0SZ=25` 并记录硬件 `pacda` 在 `T0SZ=26/25` 下的自测结果；内核故障时显示 `x16/x17` 全 64 位、当前密钥重签名 `pacda(NULL,x17)`、`T0SZ=26` 重签名、65536 个 `salt16` 暴力匹配、`TCR_EL1`、`APDAKeyLo` 与 `native_pac_keys[4]`，并在第 13/14 行同时显示 launchd 未解决用户异常的 `FAR`、用户 PC、`ESR`、`codes[0]` 与计数（launchd 若退出则仍走 Z28 `FL/FH/ESR/KRC` 与 `PL/PH` 退出面板）。291 分支、信任缓存 `73c0deb1…`、内盘只读不变。已执行 `Z30 check-base`、staging 与 `finish-readback`（顺带把 `denali_26c91_transfer_readback.switch` 固定 `sleep(2)` 改为轮询等待 FAT `VolumeUUID` 在重挂载后恢复），[Z30 介质回执](evidence/denali-26c91-z30-usb.json) sha256 `5e25cebdbf420e1829eac11e195ef323f92cbe6d47a0530925cf9b261959ce94` 确认 `ejected=True`、`internal_writes_enabled=False`、`paths_checked=8`，旧 Z29 文件已退休清理。

- [x] [Z30 实机（IMG_0353）](evidence/denali-26c91-z30-live.json)：T0SZ 根因修复生效，Z22–Z28 内核 `autda` FPAC 陷阱族消失（无 `FAULT` 行）；launchd 越过 Z28 停点后在用户态被 SIGSEGV 杀死（`NS=2`、`CLO=11`、`CSF=0x22014A01`、`CS_KILLED=0`）并触发 PID 1 `proc_prepareexit` panic（`PANIC CALL 052F1BA4 FORMAT 002805D1` = `_proc_prepareexit.cold.2` + `bl _panic_with_options`）。最后用户异常：`FAR=0x00002B01DB180E18`（超出 39 位用户上限，零级转换故障）、`ESR=0x92000004`（`DABORT_EL0` + DFSC 4）、`codes[0]=1`（`KERN_INVALID_ADDRESS`）、用户 PC `0x0000000193EC530C`。PC 已用 BaseSystem 共享缓存精确符号化：`JSC::DFG::Plan::finalize()+0x10bc`（`ldadd w8, w8, [x0]` 引用计数递减，`__TEXT 0x193A55000 -> 0x19605E4C0`，slide 0 已证；该指针数组刚由 `fastMalloc` 分配并显式 `_bzero` 清零，替换循环旧槽却读出垃圾值，为 Denali 板用户态内存状态异常而非 JSC 逻辑 bug）。launchd 静态依赖闭包（60 库）不链接 JavaScriptCore，JSC 经运行时共享区/dlopen 进入 PID 1。轨迹：`CALLS=0x164`（356）、`SVC=0x1A3`（419）、`OTHER EC=0x24000379`、`mprotect(74)` err 0、`MIB=0x000100A8`、`QUERIES=16`，与 Z27 一致（仅少一次 `I BLOCK` 只读操作）。三星内盘全程只读（SSD/WHOLE/BSD/ACCESS 均 0，`I BLOCK 0xE`）。恢复界面/磁盘工具仍未到达。
- [x] Z30 第二次启动（IMG_0354）对照：同一内核再次 SIGSEGV 但落在 `CoreNLP`（`.03`）dealloc 保留链表（PC `0x18D7593D0`，`FAR=0x0000510104A14E18`，同 `ESR 0x92000004`/`codes[0]=1`），证实故障**非确定性**（stale 指针 retain/ldadd 签名相同、框架不同），指向 bmalloc 双分配或 X1E `dc zva`/页映射异常，排除单点代码 bug。证据并入 [z30-live](evidence/denali-26c91-z30-live.json) 的 `IMG_0354` 节点。
- [ ] Z31（规划）：在 PID 1 加用户态遥测，定位两次启动（JSC / CoreNLP）故障点共同的 bmalloc 页状态与 JSC 加载触发源——(a) 打印 `x23`（`fastMalloc` 返回基址）周围 16 字节 及 `_bzero` 完成后同函数内槽值逐读回，区分「分配未清零」vs「`_bzero` 存储路径失效」；(b) 记录 dyld 共享区映射事件与 `dlopen` 调用，定位哪个 bootstrap 组件拉入 JavaScriptCore。 保持 T0SZ=25 预钉、Z26 Bastion、Z25 栈自愈、Z24 kobject 回收、Z22 39 位用户 pmap、 信任缓存与三星内盘只读策略不变。
- [ ] 观察磁盘仲裁、WindowServer 和恢复工具窗口，验证指针及键盘可操作。
- [x] 已[单独编译](evidence/denali-26c91-diskutility-objects.json)供后续磁盘工具使用的三星 NS1 读、写及刷盘接口，并核对调用方和提供方符号。[编译工具](tools/denali_26c91_diskutility.py)不生成启动包。这套接口尚未与恢复内核链接或在实机上验证。
- [ ] 在“磁盘工具”中显示所有设备并识别三星 1 TB 内盘。验证脱离原分区和测试文件的驱动，在界面内执行清盘。
- [ ] 通过 Apple 安装流程安装 26C91，核对系统卷、可写 Data 和内盘启动文件。
- [ ] 验证脱离 U 盘加载内盘 XNU、IRQ 交付、三个 APFS 卷的发布和系统根认证、可写 Data、原版 launchd、图形与输入。

## 历史记录 · S140 及以前的实验范围和结果

- [x] [IIDR 实机](evidence/denali-timer-iidr-live.json)已解码：两项均为 `0x47000070`，与 Qualcomm Gunyah 虚拟 GIC 接口相符。不是物理 GIC 型号。IIDR 至此结束。
- [x] 机主已确认可实测。只更新指定 SanDisk DENALIP2，必须核对新连接及前版回执。既往的强制卸载授权不复用。不改启动认证、ESP、启动顺序或内盘。虚拟机专用内核、用户程序和测试信任输入不得上板。
- [x] [无盘 TCG 异常观察器校准](evidence/denali-ec0-tcg.json)：两个独立构建一致，四个客体区分 NOP、未武装和两种 EC0 指令；两次实际显存记录与同帧 COPYIN、PC、指令字、原 PSTATE 一致，原 panic 保留。只验证本地开发内核的观测方法。
- [x] [调用阶段对照](evidence/denali-ec0-phase-tcg.json)：同一测试函数在模块调用前和成功返回后产生完全相同的 96 位记录与像素，只有独立阶段记录能区分。两次 NOP 对照均进 BSD。
- [x] [单核 EC0 候选](evidence/denali-ec0-field-candidate.json)：两次相同 fileset、同内核七格 VM 终点、两次各 12 个模拟帧对照、双 EFI 构建、只读 FAT 手动菜单；临时目录演练 95→100 项，不是 USB 部署或实测。
- [x] [EC0 记录版 USB](evidence/denali-ec0-field-usb.json)：原 DENALIP2 95 项先验，双备份，100 项只读回验并弹出。
- [x] [本轮 S107/E004](evidence/denali-ec0-field-live.json)：两种采样及 CRC、同版镜像和链接图核定 `_DebuggerTrapWithState+0xf0`，指令 `0xe7ffdeff`。第一接口赋值已见，无返回。旧 E014 本身仍不能还原 PC。
- [x] [debug request](evidence/denali-debug-request-usb.json)：双构建、七格 TCG、两轮各 12 个 EL1 对照、双 EFI、手动菜单、100→105 项只读回验，已弹出。
- [x] [调试请求实测](evidence/denali-debug-request-live.json)：两条 CRC 分别通过。AppleImage4 调用者及格式 `%s`，DBOP_PANIC，原始字符串实参尚未知。
- [x] [panic reason 版](evidence/denali-panic-reason-usb.json)：双构建、七格 VM Gate、两轮各 12 条 EL1 文字对照、菜单与双备份，105→110 项只读回验，已弹出。
- [x] [panic 原因实测](evidence/denali-panic-reason-live.json)：同一次的两张照片，已格式化原因是 NON-SENSICAL CRYPTO HASH METHOD，现场 /chosen 缺对应属性。旧 E014 仍不作反推。
- [x] [方法属性三组无盘对照](evidence/denali-method-tcg.json)：缺失时同一 panic，profile 原位置与末尾补回两组均返回 0 并到达 BSD 入口；不同于现场内核。
- [x] [method fix 实测](evidence/denali-method-fix-live.json)：115 项回验后实测 S111，绿绿红绿，原调用已返回，未记录返回码。旧版无需重跑。
- [x] [return code 候选](evidence/denali-return-code-candidate.json)：两次现场内核、两次 EFI、早期 VM、12 组 EL1 对照、手动菜单，以及[两个无盘 C2 客体](evidence/denali-return-tcg.json)。模拟补字段后 v2 和 AMFI 在返回后注册，最终停在 S046。
- [x] [return code 部署](evidence/denali-return-code-usb.json)：原盘弹出后由 Mac 单独重新枚举，核对新会话和相同硬件。115→120 项只读回验通过，双备份、114 个旧非菜单路径不变，已正常弹出。
- [x] [return code 实机 S046](evidence/denali-return-code-live.json)：双几何 CRC16 `9250`，AppleImage4 返回 0，同一包 `0xb→0xf` 证实随后 v2 赋值。八组加载前后标志齐全，运行时接口检查通过。未取得各扩展结果或已加载信任模块数。
- [x] [cache counts 候选](evidence/denali-cache-counts-candidate.json)：复用原始成功计数器，S046–049 每步重绘，S049 在 `machine_lockdown()` 返回后、`PE_lockdown_iokit()` 前强制停止。双构建、七格早期 VM、两轮各 15 项 EL1 对照、双 EFI 和手动菜单演练通过。
- [x] [独立无盘客体](evidence/denali-counts-tcg.json)：C2 验证原始三模块成功，静态 2、工程 1；另一窄窗口客体在 S049 时三张页表的读取掩码 7、写入掩码 0，50 页 GOP 地址转换全部匹配，显存读回 11264 个目标像素。
- [x] [无盘 C2 通用匹配](evidence/denali-matching-tcg.json)：四个独立客体中根对象任务均在 PE 返回后才由工作线程处理。两次较长跟踪在 BSD 入口之后才看到 CPU 控制器注册；首个 PPI27 早于 `enableGic` 返回，最终核对 CPU 驱动返回 1 并进根查找。不是现场结论。
- [x] [cache counts 部署](evidence/denali-cache-counts-usb.json)：单独重新枚举原 SanDisk，新连接和两个 IOMedia 均通过核对。只读核验 120 项、双备份、先写独立载荷再切菜单、只读回验 125 项后弹出。119 个旧非菜单文件未变。不重复部署。
- [x] [cache counts 单次实机 S048](evidence/denali-cache-counts-live.json)：字模、两套色格几何、右端四绿和下排一致，CRC16 `1f01`。首次实机确认 XNU 成功数静态 2、工程 1，`OSKextRemoveKextBootstrap()` 已返回。S049 位置没有白格；不能宣称停在某个函数。不要重跑本版或旧 S046。
- [x] [窄窗口 S048→S049 区间](evidence/denali-lockdown-tcg.json)：只加 33 个 PC 过滤点，471 条记录中原 250 项顺序和掩码不变。确认模拟中 `mbuf_tag_init`、日志、换栈、三段保护、延迟释放及 `machine_lockdown` 的返回位置，再到 S049 终止点。不是实机跟踪。
- [x] [lockdown interval 新版](evidence/denali-lock-interval-candidate.json)：在 S048 与 S049 之间加 S126–135 十个边界。现场和窄窗口两版各两次构建一致，重新绑定 55 个代码块、双 EFI、两轮各 15+18 个 EL1 对照和手动菜单。S049 仍无条件停机。
- [x] [无盘对照](evidence/denali-interval-tcg.json)：现场版仅七格早期 VM；独立窄版 531 条记录、12 次绘制返回和 16384 个目标像素通过。内部下排槽 50 不是 S050。
- [x] [无盘 2880×64 逻辑窗口对照](evidence/denali-interval-wide-tcg.json)：保留实际 800×600 ramfb，两个客体只差菜单 `vc-text` 一字节。各 14 组、每组 270 个原始像素；图形模式终帧核对 118784 个目标像素。文字模式下旧格偏差 5106 点，逐点符合 XNU 滚屏的差分字模写入。不是 Surface OLED 取证，不把缺格倒推成未执行。
- [x] [新版原盘部署](evidence/denali-lock-interval-usb.json)：新连接、只读预检 125 项、双备份、先载荷后菜单、只读回验 130 项，124 个旧非菜单文件不变，正常弹出。此连接不得再用，不重复部署。
- [x] [lockdown interval 同版实测](evidence/denali-lock-interval-live.json)确认 S130，CRC16 `676e`。已进入 `arm_vm_prot_finalize`，尚未证明观察器或任一保护调用已返回。
- [x] [protection split 构建](evidence/denali-protection-candidate.json)中只移动 S131、S132，保留原保护逻辑、栈切换和 S049 停点。[窄窗口](evidence/denali-protection-tcg.json)按新顺序走到 S049。[指定 U 盘](evidence/denali-protection-usb.json)已回读 135 项，129 个非菜单旧文件保持原值，正常弹出。
- [x] [protection split 实测](evidence/denali-protection-live.json)仍是 S130，CRC16 `676e`。新版 S131 在第一次保护返回后绘制，未在实机观察到。照片不能证明 S130 标记已返回。
- [x] [无盘对照](evidence/denali-hint-tcg.json)中，默认和 `use_contiguous_hint=1` 都在 KC+`0x19c000` 触发 `arm_vm_init.c` 第 1376 行断言。仅设为 0 后正常完成 1724 个不同的 L3 比较，到 S049 停驻。
- [x] [hint off 部署](evidence/denali-hint-usb.json)只改标题和启动参数，135→136 项，134 个原非菜单文件逐一匹配，旧菜单有两份备份，已弹出。
- [x] [hint off 首次实机 S049](evidence/denali-hint-live.json)确认 `machine_lockdown()` 返回，CRC16 `2c30`，S042–049 和 S126–135 均齐。尚未证明 S049 绘制函数返回、POST、通用匹配或前两次的异常 PC。
- [x] [三次无盘页表读取](evidence/denali-hint-walk-tcg.json)各核对 2,253 个描述符和 9,400 个 4 KiB 地址。局部修正后默认和显式开启两组各保留 31 组可执行区连续提示，原内核全局关闭组为 0。三组均在 S049 停驻。
- [x] [text hint 候选](evidence/denali-text-hint-candidate.json)的现场版两次构建一致，内层可执行段只有一条指令的参数变化。原断言、原保护和 S049 停点不变。EFI 额外核对整个映射初始化函数，菜单参数还原为 `window-auto=0`。
- [x] [text hint 现场部署](evidence/denali-text-hint-usb.json)核对新连接，136→141 项，135 个旧非菜单文件未变，双份菜单备份，只读重挂回验并正常弹出。
- [x] [pre-match 离线候选](evidence/denali-prematch-candidate.json)通过双构建和临时目录 141→146 项演练。[窄窗口](evidence/denali-prematch-tcg.json)确认跳过未开启的 POST，zalloc 返回，停在 S137 的通用匹配之前。[宽窗口](evidence/denali-prematch-wide-tcg.json)两组逐帧读数相符，文字组有旧格覆盖。此阶段的现场版在模拟中只验到早期 VM。
- [x] [ArmCpu 首次 GIC 访问](evidence/denali-armcpu-gic-tcg.json)四次无盘复核一致。模拟版本值 `0x3b`，随后 2 次 CTLR 写和 8 个禁用字。实机 `0x1700ffe8` 尚未读到，若版本、等待及既往 TYPER 均符合预期，循环会请求 31 个禁用字。保持实机停在通用匹配之前。
- [x] [现场版原指令的 RAM 对照](evidence/denali-armcpu-ram-tcg.json)两次各核对 512 个版本输入和 38 次分发器函数调用。合成 CTLR 配合旧 TYPER 时确认写到 `+0x1fc`。第一次等待持续忙时返回 0，没有批量写入。没有访问实机 GIC。
- [x] [text hint 实机 IMG_0290](evidence/denali-text-hint-live.json)复核标题、两套字模网格、双路 CRC、四个标签及下排。S049 和 `2c30` 与前版一致。恢复全局缺省值后局部修正仍可通过 lockdown。
- [x] [pre-match 现场部署](evidence/denali-prematch-usb.json)已核对新连接及前版 141 项，备份旧菜单到 Mac 和盘上，140 个旧非菜单文件逐一匹配。只读重挂核对 146 项后正常弹出。
- [x] [pre-match 实机 IMG_0292](evidence/denali-prematch-live.json)已确认 S137 与 `bb94`。S049 观察器、POST 包装函数和 `zalloc_iokit_lockdown` 已返回。该版在 `StartIOKitMatching` 前主动停驻。没有实机 POST 用例执行、IRQ、BSD 或用户态证据。
- [x] [GIC ID 诊断](evidence/denali-gic-id-candidate.json)通过两次现场构建、30 次无盘对照与菜单演练。[指定测试盘](evidence/denali-gic-id-usb.json)从 146 项变为 150 项，保留 145 个非菜单文件，只读回验后正常弹出。默认 CPU features，不自动进入。
- [x] [root loop 候选](evidence/denali-root-loop-candidate.json)早期入口后移 4 KiB。模拟现场对照已保留。与 SSD01 合并在同一手选菜单后，[指定 U 盘](evidence/denali-ssd-gpt-usb.json)已从 150 项更新为 156 项，149 个旧非菜单文件不变。
- [x] 已收到独立 GIC ID 实机照片，确认版本 3。新菜单合并 SSD 固件读取与 XNU root loop 两个独立手选项。S139 或 S140 只说明工作循环工厂的返回值。
- [x] 已在同一次启动读到分发器版本字 `0x1700ffe8` 与 CTLR、TYPER。原 S137 停点继续保留在旧载荷内。
- [ ] IRQ 验证独立排期。交接后避免依赖 HPPIR1/BPR1 读来判断可投递性。未验收前不清 pending/active，不打开 IRQ，不读 IAR，不改 ICC 或启动次核。控制器 ID、挂起与实际 IRQ 投递分别记录。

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
- [x] 磁盘隔离下 TCG 单核裸 XNU 与带扩展的 fileset 分测。后者有屏/无屏到根搜索，空白 md0 失败重试，HFS+ md0 成功挂载并尝试启动不存在的 PID 1。该空盘不进入用户空间。
- [x] [独立 TCG Darwin 25.5.0](evidence/darwin-console-tcg.json)：`bash tools/darwin.sh`。单核、双核均从 HFS+ md0 进入自编 EL0 PID 1；双核同次有 CPU1 上线、PPI27 和双向 SGI0 记录。控制台可启动子程序并回收，读写独立易失 APFS，错误 UUID 不挂载。原始三模块单独拒绝测试程序；正例只另加两个自编程序的开发模块。不是 Apple launchd、真实根或图形桌面。
- [x] [独立 TCG 用户态持久化](evidence/darwin-store-tcg.json)：同一临时合成盘顺序交给三个独立进程。PID 1 写入、fsync、关闭、改名、正常卸载；错误声明只读核对，无写入；新 PID 1 无原文输入，读回 4096 B 和 EOF，再次正常卸载。写入与读回均在 EL0 文件操作期间命中 LBA 34192，和内核标记页不同。不是实机、掉电或整机关机测试。
- [x] [无盘双核 Darwin 屏幕](evidence/darwin-screen-tcg.json)：PL011、GOP 像素与 EL0 指令同次记录，首次提示符及 12 条命令末尾共 13 帧。不是图形桌面、Cocoa 窗口或 Surface 显示与键鼠验收。
- [x] [单核删除、关机和热重启](evidence/darwin-cycle-tcg.json)：三个 QEMU 进程、四次启动。写入关机 → 读回、删除关机 → 重挂确认新旧两名均不存在、热重启 → 同一进程重新通过固件和 XNU，旧声明被拒，md0 上再运行子进程和关机。三次进程退出均由客体触发。不是物理掉电或安全擦除。
- [x] [单进程四次可写挂载](evidence/darwin-roll-tcg.json)：三个客体热重启依次读回、读回并删除、确认两名均不存在，最后正常关机。每轮卸载和停控制器后，由宿主核验整盘变化并刷新私有模拟 ADT；四份预置种子不同。旧声明拒写对照仍独立通过。
- [x] [每次启动重新请求随机字节](evidence/darwin-rng-tcg.json)：模拟 UEFI 随机源在内存中填 256 字节种子槽，XNU 复制并清零原槽，四份启动回执一致。热重启后不改 FAT 即可重新取种，未验证互异性和熵质量。四种坏输入均在交接前回到菜单。
- [x] [可写热重启](evidence/darwin-ticket-tcg.json)：宿主不再重写启动文件。单进程四次可写挂载、三次正常 RESET。每轮卸载、Flush 后核对两份 GPT 和 8194 页，最后分派时才经易失测试 RAM 交接下一轮摘要。四轮均独立核验运行时取种。
- [x] [正常卸载后丢失易失状态](evidence/darwin-ticket-loss-tcg.json)：下一进程用相同的七个 EFI 文件启动，初始声明不匹配，292 次读、零写、零 Flush，整盘不变，md0 继续工作。不是写到一半或真实断电。
- [x] [改名后未卸载即中断](evidence/darwin-ticket-cut-tcg.json)：在成功提示期间强停新建的 QEMU 子进程。冷进程拒写，原盘不变。[活动目录与物理引用核对](evidence/darwin-ticket-catalog.json)显示页 176 原文存在，但当前 XID 4 没有对应文件名、inode 或 extent。正常卸载的 XID 6 有三者。
- [x] [改名后显式同步](evidence/darwin-barrier-tcg.json)：两批各四个独立模拟客体，只有 F_FULLFSYNC 和全局 sync 在中断前写出自洽的下一对描述符。block 0 都仍指向 XID 4。
- [x] [新进程只读重挂](evidence/darwin-recover-ro-tcg.json)：四个固定中断盘副本分别由新客体只读挂载，APFS 选择 4/4/5/5。后两组 PID 1 按保存名读回 4096 字节及 EOF。零写、零 Flush，宿主提供固定只读输入，不是可写冷恢复。
- [x] [单次检查点 EIO](evidence/darwin-checkpoint-io-tcg.json)：两种同步操作均返回 0，但末次 NXSB 写完成状态 0x280，未发布对应位图；各自独立的冷启动新进程拒写。
- [x] [故障快照的 APFS 只读选择](evidence/darwin-checkpoint-ro-tcg.json)：两个新的只读客体均报告最大 XID 5、实际选 XID 4 @ 7，两个文件名均不存在。页 176 内容残留不代表文件可恢复。
- [x] [正常卸载时注入一次检查点 EIO](evidence/darwin-detach-tcg.json)：驱动返回 −7，八个 RamBlock 请求失败，后七个未再提交到 NVMe；VFS_SYNC、VFS_UNMOUNT 和 PID 1 的卸载仍返回 0。两组都停控制器，故障组无最终读回。新只读客体对照：健康盘 XID 6 @ 3 读回 4096 B 和 EOF；故障盘 XID 4 @ 7，无保存名。
- [x] [独立 PID 1 存储反馈](evidence/darwin-feedback-tcg.json)：保持原 VFS、syscall 返回值及写围栏。创建前、卸载后、回收子进程后，健康状态为 1 → 2 → 2，检查点写错为 1 → 3 → 3。两个新客体只读挂载分别读回 4096 B 及 EOF、两名均不存在。
- [x] [只让最终读回的最后 8 KiB 失败](evidence/darwin-last-read-tcg.json)：34 次写、3 次 Flush 均成功；PID 1 报未确认，未生成交接摘要。新客体选 XID 6，读回 4096 B 及 EOF。未确认不等于文件丢失。
- [x] [实际请求重启后的写授权检查](evidence/darwin-restart-gate-tcg.json)：原 ticket 客体分别在 RamBlock 失败计数 8、就绪值 0 时拒绝重启，PE 返回 −1，未发布后继。健康组发布第 1 代并发出 RESET。没有第二次固件启动。
- [x] [最后一次显式 Flush 单独失败](evidence/darwin-last-flush-tcg.json)：34 写成功，第 3 次 Flush（CID 338）返回 0x280，跳过最终读回，PID 1 未确认。两张盘均由新客体只读挂载至 XID 6 @ 3，读回 4096 B 及 EOF。[早先中断的对照](evidence/darwin-last-flush-pilot.json)独立保留，不计入该组。
- [x] [独立双客体：Flush 失败后请求重启](evidence/darwin-flush-restart-tcg.json)。原 ticket PID 1 确实走 syscall 55。RamBlock 零错误、ready=0，PE 返回 −1，未发布后继或请求 RESET。只有空规则组清除测试 RAM 的 MSE 并请求 RESET，未启动第二轮固件。
- [x] [宿主 STOP → 反馈 → 预检 → PE → FINISH → EFI 对照](evidence/darwin-preflight-host.json)：24 组，三种构建结果一致。预检通过后仍有 3 组被 PE 拦住、5 组被 FINISH 拦住。最后清 MSE 失败时可留下有效格式的第 1 代；只将配置副本复位而保留该页时原 EFI 读取函数可接受它。不是 RESET、第二次固件启动或冷写资格。
- [x] [独立双客体预检采集与只读核对](evidence/darwin-preflight-capture.json)：故障组停 NVMe 后、最终 STOP 回执前关闭测试 RAM 的 MSE，两次拒绝均有新心跳、控制台读、两次 statfs64、15 次写及完整 df。健康组发布第 1 代并请求 RESET，未启动第二轮固件。
- [x] [对同一对预检记录完成正式验收](evidence/darwin-preflight-tcg.json)：七件 EFI 配方重建、首次验收、独立及 CLI 重放，三份日志逐字节相同。保留原 12 GiB + 400 MiB 暂存门槛，未重采。
- [x] [宿主模拟 33 个交接中断点和两个对照](evidence/darwin-handoff-cut-host.json)：7 个中断点的完整 RAM 和模拟 PCI 配置与正常对照相同，但尚未调用模拟 HVC；其中 5 个点连 FINISH 都没有返回。未验证实际复位。
- [x] [原 ticket 同进程三次热接管的正对照](evidence/darwin-handoff-warm-tcg.json)：在一份连续记录中逐次核对 RESET、下一轮固件、292 次资格读取、代号与介质摘要衔接、写围栏和首次写。不是新版预检的第二轮启动。
- [x] [无盘 EL1 先导实验](evidence/darwin-handoff-el1-pilot.json)与[独立完整矩阵](evidence/darwin-handoff-el1-tcg.json)：后者为 32 个中断点和 4 个对照。9 处已采到有效页，7 处随后关闭 MSE，2 处还直接见到 FINISH 返回成功；均没有 RESET。区分同一 ELF 发出请求与第二次进入 EL1。
- [x] [UEFI/XNU 与合成 NVMe 的分派中断](evidence/darwin-handoff-xnu-tcg.json)：两套新客体各自正常卸载、34 写、3 Flush、259 次末端读回和 STOP。都见到 FINISH 返回 1，HVC 执行前中断组未发 RESET；对照组发出 RESET，`-no-reboot` 不进入下一轮。
- [x] [两份独立的连续双启动记录](evidence/darwin-handoff-chain-get-tcg.json)：各自从预检、STOP、FINISH 返回 1、实际 PSCI RESET 跟到下一轮固件、292 次资格读和写围栏返回 0。原预检版仅挂载，318 读、零写；支持 `get` 的独立版读回 4096 B 和 EOF，首次写在卸载中（CID 327），26 写、1 Flush 和 259 次终读通过。没有拼接旧轨迹，第二轮均由宿主结束。
- [x] [丢失易失交接状态后的冷启动](evidence/darwin-handoff-cold-tcg.json)：HVC 前中断、发出 RESET 未再启动、第二轮挂载后未 STOP 三种盘面各用两个新进程。原预检版各 292 读后状态 15，未消费票据、未开围栏，拒绝重启后仍能执行 `df` 与 `job`。独立只读版由宿主提供匹配声明，均选中 XID 6，按保存名读回 4096 B 和 EOF。六块合成盘副本均零写、零 Flush，完整内容不变。
- [x] [旧交接页的宿主离线对照](evidence/darwin-handoff-retained-host.json)：分别用三个发送方的 `ticket_out` 重建第 1 代页。在内存模型中，原热启动版对三份匹配盘面都打开写围栏，包括 HVC 前中断和回退到消费前的记录。另编的只读版不消费、不开围栏；预载期间数据变化或读错时拒绝整批。三种构建各 37 项，一致。未启动客体。
- [x] [独立只读客体](evidence/darwin-handoff-retained-tcg.json)对三张重建 VALID 页分别完成 304 读、XID 6 挂载、4096 字节和 EOF、卸载及 STOP。BUSY 在 EFI 退回菜单，错配盘在 292 读后状态 15，未挂载。五组均零写、零 Flush。未验证实际掉电留存、写授权或防回滚。
- [ ] 保留完整介质比较和写围栏，另验无需宿主重发声明的**可写冷启动恢复**、变量保存及旧授权回滚保护。XNU NVRAM 同步仍未就绪。实机动作仍等机主在场。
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
- [x] [真实 XNU 的合成联合挂载](evidence/darwin-view-tcg.json)：四种只读视图、每种两轮 12 个路径，根 union 上层优先，下层静态 init 和子程序仍可执行。内容来源与对外卷身份分开核对。未挂载真正的 SystemOS 或 App，也没有改变 OS 根认证。
- [x] [无盘 Preboot 组合](evidence/darwin-bind-tcg.json)：根 union 上逐级增加 Preboot union、System 和 usr 普通只读绑定。四组各两轮 23 个查找。真实相对符号链接与直接路径一致；内层绑定不会回退到被覆盖的同名目录或根下层。
- [ ] 另验 App 与 SystemOS 命名空间能否共存、firmlink 及真实 Data 前提。已验证的 bindfs 只有预建合成目录，实际根仍要求授权、认证和启动输入分别合格。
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
