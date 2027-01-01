# Surface Pro 11 Denali — 现场联调

## 已实测 · Z30 · IMG_0353（已出结果，T0SZ 根因修复生效，故障移入用户态 JSC）

**Z30 实机（IMG_0353，[证据](evidence/denali-26c91-z30-live.json)）：** 第 0–1 行 `S240 INIT EXEC RETURNED`（`IO 00000011`、`IRQ 00001B53`、`INFO 00000005`）+ `PANIC CALL 052F1BA4 FORMAT 002805D1`。**面板没有任何 `FAULT`/`PAC` 行**——Z22–Z28 的内核 `autda` FPAC 陷阱族（`ESR 0x72000002`、DA 密钥）彻底消失，Z28 的 host_priv `iol_pointer` 签名 NULL 陷阱已被跨过。Z30 `pmap_init()` 入口钉死 `T0SZ=25` 的根因修复在硬件上验证通过。

- 故障性质变化：这次是 **launchd（PID 1）在用户态被 SIGSEGV 杀死后正常退出**，XNU `proc_prepareexit`（`_proc_prepareexit.cold.2`，`PANIC CALL` 前一条指令为 `bl _panic_with_options`，`FORMAT` 字符串 `"%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s"` 已在部署内核内核对到）因 PID 1 退出触发 panic，`denali_exit_rows`（Z28 模板）画出退出面板。
- 退出原因（第 2/7 行）：`NS=0x2`（`OS_REASON_SIGNAL`）、`CLO=0xB`（信号 11 `SIGSEGV`）、`CHI=0`、`CSF=0x22014A01`（`CS_VALID|CS_KILL|CS_RESTRICT|CS_ENTITLEMENTS_VALIDATED|CS_RUNTIME|CS_NO_UNTRUSTED_HELPERS|CS_SIGNED`，`CS_KILLED=0`），`RV=0xB`、`GST=0xB`（`WTERMSIG=11`）、`ERP=0x95598570`（`p_exit_reason` 低 32 位）、`LEN=4`、进程名 `LAUNCHD`，描述 `NONE`。
- 最后用户异常（第 3–6、13 行）：`FAR = 0x00002B01DB180E18`（超出 `T0SZ=25` 的 39 位用户上限 `0x7FFFFFFFFF`，硬件零级转换故障，无需页表行走）；`ESR = 0x92000004`（EC `0x24` = `ESR_EC_DABORT_EL0`，ISS=4 = DFSC 4 零级转换故障，WnR 位 6 在转换故障时报告为 0）；`KRC = 1` = `KERN_INVALID_ADDRESS`（`vm_fault` 返回码）；用户出错 PC = `0x0000000193EC530C`；未解决用户异常计数 `CNT=1`、`HC=1`（`FAR>=256GiB` 计数 1）、`FT=1`（`VM_PROT_READ`）；`uu_exception=1`（`EXC_BAD_ACCESS`）、`uu_subcode=0x00002B01DB180E18`（与 FAR 一致）。
- **PC 精确符号化（slide 0 已证）**：`0x193EC530C` 位于 `dyld_shared_cache_arm64e.05` 中 `JavaScriptCore.framework` 的 `__TEXT`（`0x193A55000 -> 0x19605E4C0`），指令字 `0xB8280008` = `ldadd w8, w8, [x0]`（对 `x0` 指向对象的引用计数递减 `deref()`）。所属函数 = `JSC::DFG::Plan::finalize()`（`0x193EC4250`，`LC_FUNCTION_STARTS` 确认函数起点，下一条 `0x193EC56F8`，首指令 `pacibsp`，函数内 `adrp` 数据目标全部落在 JSC 自身段 → slide=0）。
- 故障点数据流（`JSC::DFG::Plan::finalize()` 内指针数组替换循环）：
  - `0x193EC4698: bl 0x193A625B8` = `WTF::fastMalloc(N*8)`（bmalloc，**不清零**）；
  - `0x193EC46A4: str w10(N), [x23]`（分配区首 4 字节写计数头）；
  - `0x193EC46B0: bl 0x19806E210` = GOT 链式重定位桩 → `_bzero(x23+8, N*8)`（**显式清零**元素区；目标 `0x1855EAA30` 在 `.01` 缓存，实现为标准 `dc zva` 大块 + `stnp` 尾部，小尺寸路径为 `str/strb` 循环，两者均正确清零）；
  - 循环体 `0x193EC46D4..0x193EC4720`：`x1 = [x25]`（源指针）→ `retain(x1)`（`ldadd` 系列）→ **`x0 = [x24, x27, lsl #3]`（读旧槽值）** → `str x1, [x24, x27, lsl #3]`（覆写新指针）→ `cbnz x0, 0x193EC5308`（唯一进入故障块的分枝）；
  - `0x193EC5308: mov w8, #-2`；**`0x193EC530C: ldadd w8, w8, [x0]`** ← 故障：旧槽值读出 `0x00002B01DB180E18`（垃圾，非指针）；
  - `0x193EC5310: cmp w8, #2; b.ne 0x193EC4714`（跳过销毁循环下一槽）；`0x193EC5318: bl 0x193A73D20`（`WTF::StringImpl::destroy`，仅引用计数归零路径执行）。
- 结论：该指针数组刚由 `fastMalloc` 分配并**显式 `_bzero` 清零**，替换循环读旧槽时却得到垃圾值 `0x00002B01DB180E18`。这不是 JSC 的 C++ 逻辑 bug（同一共享缓存在真机 Mac 上正常），而是 Denali 板上用户态内存状态异常，可能源：（a）`fastMalloc` 返回的 bmalloc 页在分配时未真正清零（bmalloc 惰性分配语义）且 `_bzero` 的 `dc zva` 大块路径在本硬件上未生效；（b）bmalloc 页映射/缓存一致性异常；（c）分配器头部/尺寸不匹配（`x24 = x23+8` 偏移错位）。
- **JSC 为何在 PID 1 中运行**：launchd 直接依赖 11 个系统库，静态依赖闭包仅 60 个库，**无任何库链接 `JavaScriptCore`**；`JSC::DFG::Plan::finalize` 及全部 DFG 入口（`tryFinalizeJITData`、`JITData::tryInitialize`、`JITFinalizer::finalize`）在全部 12 个子缓存中**无静态调用者**（0 个 `bl`/`b`），且均不在导出 trie。JSC 经**运行时共享区/dlopen** 路径进入 PID 1（launchd 导入 `_dlopen`），具体触发源（哪个 bootstrap 组件拉入 JSC）是下一步待查项。
- 轨迹与 Z27 对比：Z30 `CALLS=0x164`（356，Z27 为 355）、`SVC=0x1A3`（419，Z27 为 418）、`OTHER EC=0x24000379`（`last_ec=0x24`、`other_count=0x379`）、`MIB=0x000100A8`、`QUERIES=16`、`PID1 BSD=0x004A0000`（`mprotect(74)` err 0，与 Z27 完全一致）、`LAST ERR=0x02170005`、`REGION=0x01260000`；Z30 `I BLOCK=0xE`（Z27 为 0xF，少一次只读块操作）。Z30 第 1 行 panic 位置 `0x052F1BA4`（`_proc_prepareexit.cold.2`）不同于 Z27 的 `0x052F2500`（`_exit_with_reason` 冷路径家族），为同一 PID-1 退出 panic 在 Z30 内核构建中的不同内联冷路径。
- 内盘安全：三星 NVMe 全程只读（`SSD/WHOLE/BSD/ACCESS` 均 0，`I BLOCK 0xE`），恢复界面/磁盘工具/安装器**仍未到达**。

### 第二次启动对照（IMG_0354，同一 Z30 内核）

**IMG_0354（[证据](evidence/denali-26c91-z30-live.json) `IMG_0354` 节点，source sha256 `35ca871a…`）：**
同一部署内核（`3bdcb8d2…`）的第二次启动，`PANIC CALL 052F1BA4 FORMAT 002805D1` 与第一次完全一致
（同一 `proc_prepareexit` 冷路径），但用户态故障点**完全不同**：

| 字段 | 第一次（IMG_0353） | 第二次（IMG_0354） |
| --- | --- | --- |
| 步骤标签 | `S240` | `S237`（同一 INIT EXEC RETURNED 阶段的构建特定编号） |
| 最后用户 PC | `0x0000000193EC530C` | `0x000000018D7593D0` |
| 所在库 | JavaScriptCore（`.05`） | CoreNLP（PrivateFramework，`.03`，`0x18d6e9000 -> 0x18d8050c0`） |
| 指令 | `ldadd w8, w8, [x0]`（引用计数递减） | `sub x19, x19, #8`（dealloc 保留链表步进，callee `0x18D759338` 做 `ldr x0,[x1]; cbz; bl 0x19006CCF0`=`ldadd` retain） |
| 最后 FAR | `0x00002B01DB180E18` | `0x0000510104A14E18` |
| ESR / codes[0] | `0x92000004` / 1 | `0x92000004` / 1（相同） |
| CALLS / SVC | `0x164` / `0x1A3` | `0x163` / `0x1A2`（各少一次） |
| ERP | `0x95598570` | `0x8F892740`（`p_exit_reason` 内核指针每次启动不同） |
| I BLOCK | `0xE` | `0xE`（相同） |

**结论：故障非确定性。** 两次启动的故障签名完全相同（stale 指针的 retain/`ldadd`、
`DABORT_EL0` 零级转换故障、`KERN_INVALID_ADDRESS`、`SIGSEGV` → PID 1 panic），
但落点框架不同（JSC DFG vs CoreNLP），FAR 不同。这排除了"某个特定函数写坏指针"的
单点 bug 假设，指向**共享内存子系统异常**：bmalloc 分配块 stale/aliased（双分配），
或 X1E 上 `dc zva` / 页映射故障导致新分配内存未真正清零。与 Z31 候选 (a)
"用户态遥测 bmalloc 页状态 + `_bzero` 读回验证"直接对应。

### 下一步（Z31 候选）

1. **用户态内存状态采集**：在 PID 1 的 `JSC::DFG::Plan::finalize()` 故障点前加遥测行，打印 `x23`（`fastMalloc` 返回的分配基址）周围 16 字节、`_bzero` 完成后同函数内的槽值读回（逐槽比对是否真为 0），以及 bmalloc zone/页状态，以区分「分配时未清零」vs「`_bzero` 存储路径失效」。
2. **JSC 加载触发源**：在 PID 1 记录 dyld 共享区映射事件与 `dlopen` 调用，定位是哪个 bootstrap 组件拉入 `JavaScriptCore`（候选：`libswiftPrespecialized`、某 PrivateFramework 的 lazy load、或 launchd 的 `com.apple.launchd` 服务 plist 触发的 `dlopen`）。
3. 保持 T0SZ=25 预钉、Z26 Bastion、Z25 栈自愈、Z24 kobject 回收、Z22 39 位用户 pmap、信任缓存与三星内盘只读策略不变。

---

## 已写入 U 盘、待 Surface 实测 · Z30 · 从根因修复 T0SZ 切换导致的已签名 NULL 数据指针 PAC 失效，并附硬件自证面板


## 已写入 U 盘、待 Surface 实测 · Z30 · 从根因修复 T0SZ 切换导致的已签名 NULL 数据指针 PAC 失效，并附硬件自证面板

### Z28 实机结论（[证据](evidence/denali-26c91-z28-live.json)，IMG_0352）

- 第 0–1 行：`S240 INIT EXEC RETURNED`（`IO 00000011`、`IRQ 00001C84`、`INFO 00000005`），`FAULT PC 0495B118 LR 0495B154 ESR 72000002`。退出原因 magic 未置位（`denali_exit_rows` 未画），说明这次不是 launchd 被 SIGSEGV 杀死，而是内核自身在 FPAC 异常里 panic（`handle_pac_fail` → `panic_with_thread_kernel_state` → `denali_abort_line` + `denali_fault_state`）。
- 故障点：`PC = BASE + 0x0495B118` = `_ipc_port_lock_check_aligned+0x54`，指令字 `0xDAC11A30` = **`autda x16, x17`**（内联 `ip_label_get` / `__io_label_validate` 用 DA 密钥认证 `port->iol_pointer`）。`LR = +0x0495B154`（`_waitq_held` 返回后循环回到 `autda` 处留下的链接寄存器）。
- 调用链（第 4 行 `CALL` 前 5 帧已与符号表核对）：`_sleh_synchronous`（`052C9C88`）→ `_mach_syscall`（`04B8D1A4`）→ `_ipc_port_copyout_send`（`0495F824`）→ `_ipc_object_copyout`（`04958790`，`bl _ipc_port_lock_check_aligned` 返回点）→ `_ipc_port_lock_check_aligned+0x54`。
- 端口与操作数：`io_bits = x0 低32 = 0x00000219` → `io_type = 0x19 = 25 = IKOT_HOST_PRIV`（host_priv 特权主机端口）、`io_state = 2`（`IO_STATE_IN_SPACE_IMMOVABLE`），盐 `X8 = 0x000063D6 = 0x61BD + 0x219`（`0x61BD` 为 `"ipc_object.iol_pointer"` 字符串判别式低 16 位）完全吻合；`x17`（判别式混合后的修饰子）低 32 位 `0xC995B060`（即端口地址低 32 位）；`x16`（从 `[port+8]` 读出的 `iol_pointer`）由第 5 行 `KHI` 和第 2 行末位拼出 = **`0x007BE440_00000000`**。内核 `T1SZ_BOOT = 26`（38 位 VA，PAC 为 bits `[63:38]` 共 26 位），故 `x16` 的低 38 位地址全 0、PAC 字段 = `0x1EF91`（奇数 → **bit 38 = 1**），是标准的 **`PACDA` 签名 NULL**。
- 轨迹变化：Z28 的 launchd 越过了 Z27 的死点（未发生 `exit`/信号退出）：`CALLS=0x153`（339）、`SVC=0x174`（372）、`OTHER EC=0x24000201`（`last_ec=0x24`，`other_count=0x201`=513），16 次 sysctl 后最后 BSD 调用为 **`access(33)` 返回 `ENOENT`**（`PID1 BSD` 与 `LAST ERR` 均为 `0x00210002`），随后发起 Mach 端口拷贝才在内核里撞上 host_priv 标签 `autda`。Bastion 补丁仍生效（第 14 行 `BSN RHI 0041B140 ... CNT 0000007B`）。

### 跨轮根因统一（Z22–Z28 内核 `autda` 陷阱同根）

1. Z22 的 `pmap_switch_user_ttb()` 在首个用户 pmap 激活时把 `TCR_EL1.T0SZ` 从 26（38 位）永久切到 **25（39 位）**，且切到 `kernel_pmap` 也不恢复 26。数据指针 PAC 指令（`PACDA/AUTDA/XPACD`）对低半区/NULL 指针按 **`T0SZ`** 决定 PAC 字段位置（`T1SZ` 不变则高半区内核指针与 IA 指令返回指针不受影响）。
2. Z25 面板上 `xpacd` 的机器实测结果 `xpacd(0x004B30C000000000) = 0x0000004000000000` 是直接铁证：它清掉了 bits `[63:39]`、单独保留了 bit 38（`0x40_00000000`），证明运行时的数据指针 PAC 位宽已经是 **25 位 PAC 在 `[63:39]`、地址字段 39 位 `[38:0]`**（对应 `T0SZ=25`）。
3. 四个子系统（Z22 `ip_kobject`、Z23 `iol_pointer`、Z24 `stack.next`、Z25 `bastion_globals[0]`、Z28 `iol_pointer`）里抓到的原始槽值 `0x0012C540_00000000`、`0x000BA7C0_00000000`、`0x004B30C0_00000000`、`0x007BE440_00000000` **根本不是内存低 32 位被清零的随机损坏**，而是切换前在 `T0SZ=26` 下 `PACDA(NULL, mod)` 合法生成的**签名 NULL**：低 38 位地址本来就是 0，bits `[63:38]` 是 26 位签名，其最低位恰好落在 bit 38（四次观测均为 1）。`T0SZ` 切到 25 之后，`AUTDA` 按 `[38:0]` 当地址、`[63:39]` 当 PAC 去认证旧签名，bit 38 既被当成多出来的地址位又不在 PAC 计算值里 → 认证失败报 `ESR 0x72000002`（DA 密钥 FPAC）。`retab/paciasp` 走 IA 密钥且 `T1SZ=26` 未变，所以函数返回几百万次都不会出错。

### Z30 改动（与 Z29 的关系及工具链修正）

Z30 = Z29 的逻辑内容 + 内联汇编换行分隔修正（Z29 未在 Surface 上机）：

- **根因修复（`pmap.c` `pmap_init()` 最开头）**：在任何 `zone_create_ext`、`ipc_init`、`host_init`（host_priv 端口 `iol_pointer` 就在 `ipc_host_init` 里创建签名）、栈缓存初始化与 MAC/Bastion 策略初始化之前，一次性把 `TCR_EL1.T0SZ` 固定为 **25** 并做 `tlbi vmalle1; dsb sy; isb` 上下文同步。稳态 `TCR_EL1` 与 Z22–Z28 完全相同（`T1SZ=26`、`T0SZ=25`），只是不再“先按 `T0SZ=26` 签名、再按 `T0SZ=25` 认证”。用户 39 位页表几何、`pmap_user_va_bits` 与 Z22 补丁保持不变。
- **同位置硬件 `pacda` 自测（纯寄存器指令，绝不解引用 TTBR0 内存，不会触发缺页）**：分别在临时 `T0SZ=26` 与 `T0SZ=25` 下用固定判别式 `0xDEADBEEF` 对 `NULL` 和 `0x1234567800000000` 执行 `pacda`，结果存入 `denali_exit_info[100..103]`，切换前后 `TCR_EL1` 存入 `[96]/[97]`，完成标记 `0x5A29C0DE` 存入 `[104]`。这样可以直接在屏幕上验证“`pacda` 结果确实随 `T0SZ` 改变”（第 6 行 `V26H != V25H` 且 `MFLG` bit `0x10` 为 1）。
- **工具链修正记录**：核验 Z29 的 `pmap.o` 反汇编时发现 `"msr tcr_el1, %0; isb"` 只生成了 `msr`——Apple clang 的 AArch64 内联汇编把 `;` 当作行注释起始符，分号后的 `isb`、`dsb sy; isb` 全部被静默丢弃。Z29（已一度写入 U 盘）因此在未上机前弃用；Z30 全部改用 `
	` 换行分隔，并在 `verify()` 中直接反汇编 `pmap.o` 与 `ArmCpu.o` 断言 `msr TCR_EL1` 后紧跟 `isb`、4 个 `pacda` 与 `dsb` 均存在。291 链接分支、`missing/stubbed=0`、信任缓存 `73c0deb1…`、启动参数、内盘只读策略全部不变。
- **其他保留项**：Z26 Bastion 非陷阱二进制补丁、Z25 栈缓存自愈、Z24 kobject 软回收、Z28 `handle_user_abort` 用户异常采集与 `kern_exit.c` 退出捕获，另在 `handle_user_abort` 里监控 `APDAKeyLo_EL1`（基线 `[88]`、最近 `[89]`、变化次数 `[92]`）。

### Z30 构建与部署状态

- [Z30 构建回执](evidence/denali-26c91-z30-build.json)：内核 sha256 `3bdcb8d2c11080c2411d5d86e879e9ce46468180a97308e276c32ba1a05979d5`（142868480 字节），bundle 目录 `boot-qrxmviy4`，bundle sha256 `bd93790aef2f7de428b5c8e353cf756a145c3e676f401ad1f5a41fe5b88cf0c4`。
- 当前 U 盘状态：**Z30 已只读写入 SanDisk 并自动弹出**（[Z30 介质回执](evidence/denali-26c91-z30-usb.json)，sha256 `5e25cebdbf420e1829eac11e195ef323f92cbe6d47a0530925cf9b261959ce94`）。回执确认 `title = Z30 - macOS 27.3.1 Recovery - internal NVMe read only`、`ejected: True`、`internal_writes_enabled: False`、`autoboot: False`、`paths_checked = 8`（7 个完整文件摘要重读校验通过，含 `SYSTEM01.BIN` 共 8 路径核对）；U 盘内原有的 Z29 启动文件与旧备份共 10 个退休文件已全部清理，payload 目录只剩 `Z30Boot.efi` 与 `Z30Kernel.macho`（含 `.adt`、`.trustcache`）等 Z30 文件，手动启动项只有 Z30 一个。
- 部署过程备注：`check-base` 通过后首次 `deploy` 在重挂载 FAT32 分区时遇到 Disk Arbitration 延迟——挂载返回后 `diskutil list -plist external physical` 里的 `VolumeUUID` 尚未恢复（原固定 `sleep(2)` 不够），导致 `guard()` 里的 `find_target()` 报 `known external DENALIP2 absent or ambiguous`。首次中断发生在写盘前（重跑后完成 staging）；staging 后 `prune` 入口的 `guard()` 再次撞上同一窗口。已将 `tools/denali_26c91_transfer_readback.py` 的 `switch()` 固定等待改为最长 60 秒轮询 `usb.find_target()` 直到 UUID 恢复再执行 `guard()`，随后运行 `Z30 finish-readback` 一次性完成退休清理、切回只读、全量摘要重读与自动弹出（`Disk disk4 ejected`）。三星内盘全程未连接写入，写盘工具只操作 SanDisk。

### Z30 面板判读表

普通进展行仍来自 `log_rows`（第 7–12、15–18 行：GOP/SAM BUS/EXEC/CALLS/SVC/OTHER EC/PID1 BSD/QUERY/AES/SSD/DEFAULTS/A WAIT）。若 **launchd 退出**（`denali_exit_info[0]` magic 置位），走 Z28 的退出判读表（第 2 行 `NS/CLO/CHI/CSF`、第 3 行 `FL/FH/ESR/KRC` 为最后用户异常 FAR 与 ESR/返回码、第 4 行 `PL/PH/CNT/FLG` 为用户出错 PC 与计数）。若**内核故障 panic**，`denali_fault_state`（一次性防重入）画以下行，4 格 hex 均在索引 **11、25、39、53**：

| 行 | 标签（索引 11/25/39/53 四个 hex） | 含义与预期 |
| --- | --- | --- |
| 第 2 行 | `X16H` / `X16L` / `PKH` / `PKL` | 故障寄存器 `x16` 完整 64 位高/低 32 位；`PK` = 用当前 CPU `APDAKey` 与故障 `x17` 修饰子在当前 `TCR` 下现场执行 `pacda(0, x17)` 得到的重签名 NULL（完整 64 位） |
| 第 3 行 | `X17H` / `X17L` / `N2H` / `MFLG` | `x17` 完整 64 位高/低 32 位（低 32 位 = 端口地址低 32 位，`X17H` 低 16 位 = 端口 bits 47..32，高 16 位 = salt16）；`N2H` = 在 `T0SZ=26` 下重签名 NULL 的高 32 位；`MFLG` 标志位见下表 |
| 第 4 行 | `CALL` 后 5 个内核偏移 | 与 Z28 相同的 PAC 去签名帧链返回地址（相对 `0xfffffff007004000`） |
| 第 5 行 | `S16A` / `S16B` / `TCRL` / `TFIX` | 遍历全部 65536 个 `salt16` 用 `pacda` 重签比对找出的第 1、2 个匹配盐值（无匹配为 `FFFFFFFF`）；`TCRL` = 故障时 `TCR_EL1` 低 32 位（低字节应为 `0x19` 即 `T0SZ=25`，bits `[21:16]` 应为 `0x1A` 即 `T1SZ=26`）；`TFIX` = `pmap_init` 修复后记录的 `TCR_EL1` 低 32 位（低字节也应为 `19`） |
| 第 6 行 | `V26H` / `V25H` / `AKL` / `NKL` | 自测 `pacda(NULL, 0xDEADBEEF)` 在 `T0SZ=26` 与 `T0SZ=25` 下的结果高 32 位（预期两者**不同**，直接证明硬件 `pacda` 受 `T0SZ` 控制）；`AKL` = 故障时实时 `APDAKeyLo_EL1` 低 32 位；`NKL` = 内核数组 `native_pac_keys[4]` 低 32 位（用于交叉核对 PAC 密钥是否一致） |
| 第 13 行 | `UAL` / `UAH` / `UPL` / `UPH` | 最后一次未解决用户态访存异常的出错地址 `FAR`（低/高 32 位）与**用户态出错指令 PC**（低/高 32 位）——同时用来追 Z27 launchd SIGSEGV 的真正地址！ |
| 第 14 行 | `UES` / `KRC` / `UCN` / `UHC` | 最后一次用户异常 `ESR` 低 32 位、`vm_fault` 返回码 `codes[0]`、未解决异常总次数与 `FAR >= 256 GiB` 异常次数 |

`MFLG` 位含义：`0x1` 当前 `TCR` 重签名 == 存储 `x16`；`0x2` `T0SZ=26` 重签名 == 存储 `x16`；`0x4` 至少找到一个 `salt16`；`0x8` `pmap_init` 自测完成标记在；`0x10` 硬件自测 `V26 != V25`（`pacda` 受 `T0SZ` 影响实锤）；bits 8–15 为 `salt16` 匹配个数；`0x10000` 实时 `APDAKeyLo` 等于 `native_pac_keys[4]`；`0x20000` 未观测到 `APDAKey` 运行中变化。

**上机操作步骤（Z30 已写入 U 盘并弹出，可直接上机）**：把 SanDisk 从 Mac 拔下插到 Surface，在菜单里选 **`Z30 - macOS 27.3.1 Recovery - internal NVMe read only`**（U 盘上旧的 Z29 项已在部署时退休清理，正常不会出现在菜单中；万一列表里还看到旧的 Z29 条目请不要选），短按电源确认，下一次提示按 **M**。面板停住约 15 秒无变化后拍完整 19 行（正对屏幕，保证第 2–6 行与第 13、14 行数字清晰）。若顺利进入恢复界面则拍界面，并打开“磁盘工具 → 显示所有设备”拍设备列表（内盘仍只读，先不要抹掉/分区）。

## 已实测 · Z28 · 捕获 launchd 路径与 host_priv 端口标签 PAC 认证失败（IMG_0352 已出结果，判读表留档）


[Z27 实机](evidence/denali-26c91-z27-live.json)（IMG_0350）用防覆盖面板拿到了干净的 PID 1 退出原因：`launchd` 收到 **SIGSEGV（11 号段错误）** 而死（namespace 2 = `OS_REASON_SIGNAL`、subcode 11、`rv=11`、`csflags 0x22014A01` 中 `CS_KILLED` 位为 0、`DESC` 为 `NONE`）。它的执行停在与 Z18–Z21/Z26 完全相同的点：第 16 次 sysctl（`MIB=0x000100A8`）返回 0、`mprotect(74)` 返回 0、`OTHER EC = 0x24000379`（最后异常 `0x24` = EL0 数据访问异常，累计非 SVC 异常 889 次）。Z22 的 39 位用户 pmap 消除了 Z21 的 `_pmap_enter` 非法 VA panic，但那次用户内存访问现在以 SIGSEGV 告终，尚未知道出错地址与失败原因（`KERN_INVALID_ADDRESS` 还是 `KERN_PROTECTION_FAILURE`，是普通映射失败还是 39 位页表映射写入后仍翻译/权限失败）。

Z28 保留 Z27 全部退出捕获与防覆盖逻辑、Z26 Bastion 非陷阱补丁、Z25 栈缓存自愈与 Z22 39 位用户 pmap，只增加纯内存写的遥测（无跨模块新 `bl`，**291 链接分支不变**、`trustcache` 不变、内盘只读不变）：

- **在 `handle_user_abort`（`sleh.c`，本来就在重编译列表中）**，位于所有 `vm_fault` 无法解决的用户缺页/访存异常即将通过 `boot_progress_user_abort` / Mach 异常分发出去的唯一公共点之前，写入 `denali_exit_info[64..78]`：最后一次未解决用户异常的 `fault_addr`（64 位 `FAR`）、`get_saved_state_pc(state)`（用户态出错指令 PC，64 位）、完整 `esr`、`codes[0]`（`vm_fault` 返回的 `kern_return_t`，或异常 fault code）、累计未解决异常次数；另外单独记录 `fault_addr` **最大值**那次异常的 `FAR`/`ESR`/`codes[0]`/用户 PC（防止后续小地址异常覆盖掉 `0x7BFC...` 这类高地址线索），以及 `FAR >= 0x4000000000`（≥ 256 GiB）的未解决异常计数与最后一次的 `fault_type`。
- **在 `proc_handle_critical_exit`（`kern_exit.c`）** 把数组扩为 `denali_exit_info[128]` 并增写：当前线程 `ut->uu_exception`、`ut->uu_code`、`ut->uu_subcode`（由 `handle_ux_exception` 写入，即传给 `threadsignal` 的 64 位异常子码/出错地址）与 `p->p_exit_reason->osr_flags`（bit `0x4` = `FROM_USERSPACE` 来自用户态系统调用；bit `0x400` = `SHAREDREGION_FAULT` 位于共享缓存区）。

Z28 已构建并只读写入 SanDisk 弹出（[构建回执](evidence/denali-26c91-z28-build.json)、[介质回执](evidence/denali-26c91-z28-usb.json)）。内核 sha256 `79e18f60f05e7036adb466a46e7ede8d7178bba0faf8db9db150354ad3b714f2`（142868480 字节），bundle sha256 `61c0559a684689b4e2b9dbfd9c7789e56b4e9375698c5a9fde32fc1cedf21b8d`，bundle 目录 `boot-lw02p58d`，信任缓存 `73c0deb1…` 与启动参数不变。

### Z28 面板判读表

每行的四个十六进制数字统一在**字符索引 11、25、39、53**（每 14 字符一格，8 位大写十六进制）。凡带 `lo/hi` 的 64 位值：**完整 64 位 = (hi 字段 << 32) | lo 字段**。

| 行 | 标签模板与 4 个十六进制字段 | 含义与判读要点 |
| --- | --- | --- |
| 第 2 行 | `NS`（11）、`CLO`（25）、`CHI`（39）、`CSF`（53）+ 末尾进程名 | 预期仍与 Z27 相同：`NS=00000002`（`OS_REASON_SIGNAL`），`CLO=0000000B`（11），`CHI=00000000`，`CSF`（`CS_KILLED` 位 `0x01000000`） |
| 第 3 行 | `FL`（11）、`FH`（25）、`ESR`（39）、`KRC`（53） | **最后一次未解决用户异常的 FAR 低 32 位（`FL`）与高 32 位（`FH`）**；`ESR` 低 32 位（高 6 位 `ESR>>26` 为异常类：`0x24` = EL0 数据异常，`0x20` = EL0 取指异常；低 6 位 `ESR & 0x3F` 为 DFSC 故障状态码：`0x04/05/06/07` 分别是 L0/L1/L2/L3 翻译错误，`0x0C/0D/0E/0F` 是 L0..L3 权限错误，`0x08/09` 是访问标志错误；`ESR & 0x40` 为写访问 WnR）；`KRC` = `codes[0]`（`vm_fault` 返回值：`00000001` = `KERN_INVALID_ADDRESS` 地址未映射，`00000002` = `KERN_PROTECTION_FAILURE` 权限不足，`00000005` = `KERN_FAILURE`） |
| 第 4 行 | `PL`（11）、`PH`（25）、`CNT`（39）、`FLG`（53） | 最后一次未解决用户异常时的**用户态出错指令 PC**（低 32 位 `PL`、高 32 位 `PH`；可用于查 launchd/dyld 内指令）；`CNT` = 未解决用户异常总次数；`FLG` = `exit_reason->osr_flags`（`0x4` 表示用户态 syscall 主动带原因退出；`0x400` 表示共享缓存区故障） |
| 第 5 行 | `ML`（11）、`MH`（25）、`MES`（39）、`MKC`（53） | **全程 `FAR` 最大的那次未解决异常的出错地址**（`ML` 低 32 位、`MH` 高 32 位——若 `MH` 为 `0000007B` 或 `00000073` 等即坐实落在 Z21 的 xzone 高地址区），以及该次 `ESR`（`MES`）与 `codes[0]`（`MKC`） |
| 第 6 行 | `XL`（11）、`XH`（25）、`HC`（39）、`FT`（53） | 最大 `FAR` 异常对应的用户 PC（低 32 `XL`、高 32 `XH`）；`HC` = 出错地址 ≥ 256 GiB 的未解决异常次数；`FT` = 最后一次异常的 `fault_type`（`VM_PROT_*` 原始值，可区分读/写/取指） |
| 第 7 行 | `RV`（11）、`GST`（25）、`ERP`（39）、`LEN`（53）+ 末尾进程名 | 同 Z27：`RV`（原始 `rv`，预期 `0000000B`）、`GST`（低 16 位信号号，预期 `000B` = SIGSEGV）、`LEN`（描述长度） |
| 第 8–12 行 | `log_rows` 原有行（`PID1`、`EXEC/CALLS`、`SVC/OTHER EC/PID1 BSD`、`LAST ERR/REGION`、`QUERY`） | 对照 `CALLS`/`SVC`/`OTHER EC`/`QUERIES` 是否与 Z27 一致（若 `HC>0` 且 `KRC`/`MKC` 揭示映射后权限失败，可反推 39 位页表属性问题） |
| 第 13 行 | `UL`（11）、`UH`（25）、`UEX`（39）、`UCD`（53） | `handle_ux_exception` 交给 BSD 信号层的 `uu_subcode`（低 32 位 `UL`、高 32 位 `UH`）、`uu_exception`（`UEX`：Mach 异常类型，`00000001` = `EXC_BAD_ACCESS`）与 `uu_code`（`UCD`：`00000001` 地址无效 / `00000002` 权限失败）。与第 3 行交叉核对：若第 3 行非零而第 13 行为另一地址，说明 SIGSEGV 来自不同路径 |
| 第 14 行 | `DESC1` + 64 字符 | 退出原因描述（Z27 下为 `DESC1NONE`） |

操作步骤：选 **`Z28 - macOS 27.3.1 Recovery - internal NVMe read only`**，短按电源确认，下一次提示按 **M**。面板停住约 15 秒无变化后拍完整 19 行（正对屏幕，确保第 3–7 行与第 13 行的十六进制数字清晰）。若意外进入恢复界面则直接拍界面，并打开“磁盘工具 → 显示所有设备”拍设备列表（内盘仍只读，先不要抹掉/分区）。

## 已实测 · Z27 · 直接读取 launchd（PID 1）退出原因的命名空间、subcode、信号与描述字符串

Z26 保留了 Z25 栈缓存自愈并对闭源 `_bastion_profile_retain_transient` 打了非陷阱 post-link 补丁。[Z26 实机](evidence/denali-26c91-z26-live.json)（IMG_0349）证明这一步成功让 launchd 进入用户态，但随后 launchd 异常终止并触发 PID 1 退出原因 panic：

- 第 0 行 `S240  INIT EXEC RETURNED  IO 00000011  IRQ 00001BD7  INFO 00000005`；第 8 行 `PID1 = 5`（`init_stage = 5`）；第 9 行 `EXEC 20010000 CALLS 00000164 ROLES 00000001 FRAMES 00000000`；第 5 行 `STG = 5`。launchd 的 `exec` 已成功并进入 EL0。
- 用户态轨迹与 Z18–Z21 完全相同：`CALLS = 0x164`（356 次 launch/Mach 调用）、`SVC = 0x1A3`（419 次 SVC）、`OTHER EC = 0x24000379`（最后异常类 `last_ec = 0x24`、累计非 SVC 异常 `other_count = 0x379`）、`QUERIES = 16`（第 16 次 sysctl 完成步骤 10 返回，`MIB = 0x000100A8`）。区别是：Z21 在此之后因 libmalloc xzone 在 455–512 GiB（约 496 GiB `0x7BFC000000`）申请映射、超出 38 位用户 pmap 上限 256 GiB 而 panic；Z26 已有 Z22 的 39 位用户 pmap，该非法 VA panic **没有**再发生。
- 新的第 1 行：`PANIC CALL 052F1960 FORMAT 00280751`。二进制核对确认 `0x052F1960` 是 `_proc_prepareexit.cold.2` 内 `0x052F195C` 处 `bl _panic_with_options` 的返回地址（`mov w2, #8224` = 选项 `0x2020`），`0x00280751` 处字符串逐字节等于 `"%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s"`。该格式只出现在 `bsd/kern/kern_exit.c` 的 `proc_handle_critical_exit()` 且 **`p->p_exit_reason != OS_REASON_NULL`**（存在结构化退出原因）分支。
- 第 10 行 `PID1 BSD = 0x004A0000`（系统调用 74 = `mprotect` 返回错误码 0；挂钩只在系统调用返回时写结果，进入 `exit(1)` 会写 `0x0001FFFF`）。说明 launchd **不是主动调用 BSD `exit(1)`** 退出，而是收到致命信号（如代码签名 `CS_KILLED`、SIGSEGV 等）或走 Mach/退出原因终止路径。第 11 行 `REGION = 0x01260000`（294 = `shared_region_check_np` 成功）、`SPAWN = 0`、`SP ERR = 0`（`posix_spawn(244)` 未返回）、`LAST ERR = 0x02170005`（535 号调用 err 5）。与 Z21 最后一行 `PID1 BSD` 也是 `0x004A0000` 对照可见：在 Z21 时 launchd 运行到这一步就发生了 xzone 用户缺页，而在 Z26 允许映射该 VA 后，launchd 在后续初始化中终止。
- 第 14 行 `BSN RHI 0039E740 RLO 00000000 SHI 00000040 CNT 0000007D`：Bastion 补丁被调用 125 次且全程无 `autda` 陷阱（`kernel.macho` 已验证补丁 72 字节完全在位）。槽 0 原始值已变为 `0x0039E740_00000000`（低 32 位仍为 0），`xpacd` 后高 32 位为 `0x00000040`（bit 38 形态延续）。
- **面板二次覆盖假象**：第 1 行是第一次 panic（`proc_handle_critical_exit` 退出原因 panic），但第 2–6、13、14 行的 `PAC` / `CALL` / `CALL2` 是之后 panic 处理期间发生的**第二次异常**（`fleh_invalid_stack` 无效异常栈 → 嵌套 panic → debugger/kdp trap）由 `denali_fault_state()` 写入的——`denali_abort_line` 和 `denali_panic_line` 都有 `panic_drawn` 保护，唯独 `denali_fault_state` 没有。第 13 行目视多出的 `0`、`T` 与末位 `0` 是初始模板 `" STK  EVT 00000000  CNT 00000000  OK  00000000  RST 00000000"` 在索引 14、41、50、59 处的残留字符，已按 C 缓冲模拟逐字节复现。

Z26 面板没有显示退出原因的 `osr_namespace`、`osr_code`、`rv`（信号/退出状态）、`CS_KILLED` 标志和描述字符串——这五项在 `proc_handle_critical_exit` 里全都有。Z27 保留 Z26 Bastion post-link 补丁与 Z25 栈缓存自愈，另外：

1. `tools/denali_26c91_disk_kernel.py` 的 `source_units` 增加 `'kern_exit': ('bsd', 'kern')`，重新编译 `bsd/kern/kern_exit.c`：在 `proc_handle_critical_exit` 中 `exit_reason_get_string_desc(p->p_exit_reason)` 之后、任何 `coredump`/`sync`/`panic_with_options` 之前，若 `p == initproc` 且尚未记录，则把结果写入新定义的全局 `uint64_t denali_exit_info[64]`（普通可写 `__DATA`，`aligned(64)`），最后以 release 原子写 `denali_exit_info[0] = 0x4558495450494431ULL`（`"EXITPID1"`）作为就绪标志。
2. `ArmCpu.cpp` 以 `extern "C" uint64_t denali_exit_info[64];` 只读该数组（不引入任何跨模块函数调用，链接分支仍为 **291**，`kernel.macho.trustcache` 与 ADT 不变）。新增 `denali_exit_rows(base)`：仅当 magic 匹配时绘制第 2、3、4、5、6、7、13、14 行（文字先转大写并清洗为面板字库支持的 `A–Z`/`0–9`/`.`/`_`/`-`/空格），并返回 `true`。
3. 防二次覆盖：`denali_panic_line` 在 `log_rows(base)` 之后调用 `denali_exit_rows(base)`；`denali_fault_state` 在开头检测 magic 匹配则**只重绘上述退出信息行并立即 `return`**；`denali_panic_map` 在 magic 匹配时**直接 `return`**；`draw()` / `denali_abort_line` 原有 `panic_drawn` 保护保持第 0、1 行不变。这样即使随后再次发生 `fleh_invalid_stack` 嵌套异常，退出原因文本也永远不会被冲掉。

Z27 已构建并通过完整离线核验后只读写入 SanDisk（已自动弹出）：内核 sha256 `f8e2a1de730882fc911ee5f26ed4a10814d84a849978876acf159815c1a0ade8`（142868480 字节，291 分支，内核文本尺寸与 Z26 相同故一次收敛完成），bundle sha256 `8b18687fa5b465b0498317906342f1f446e0754dd67e987834340468a8592b77`，`kernel.macho.trustcache`（`73c0deb1…`）与启动参数与 Z26 完全一致。见[构建回执](evidence/denali-26c91-z27-build.json)与[介质回执](evidence/denali-26c91-z27-usb.json)。

| 面板行 | Z27 显示模板（`xxxxxxxx` 为 8 位大写十六进制） | 含义 |
| --- | --- | --- |
| 第 0 / 1 行 | `S240 ... INFO 00000005` / ` PANIC   CALL xxxxxxxx FORMAT 00280751` | 退出原因 panic；若 `FORMAT` 为 `00280751` 则再次确认走的是有 `exit_reason` 的分支 |
| 第 2 行 | `      NS   xxxxxxxx CLO  xxxxxxxx CHI  xxxxxxxx CSF  xxxxxxxx ` + 末尾 8 字符大写进程名（hex 在 11/25/39/53，进程名在 62） | `osr_namespace`、`osr_code` 低 32 位（`CLO`）、高 32 位（`CHI`）、`csflags`（`CSF`，检查 bit `0x01000000` 是否为 1，即 `CS_KILLED` 代码签名杀死） |
| 第 3–6 行 | ` DESC1` / ` DESC2` / ` DESC3` / ` DESC4` + 各 64 字符大写文本 | `exit_reason` 描述字符串第 1–256 个字符（共 256 字符） |
| 第 7 行 | `      RV   xxxxxxxx GST  xxxxxxxx ERP  xxxxxxxx LEN  xxxxxxxx ` + 末尾 8 字符进程名（hex 在 11/25/39/53） | `rv` 原始 32 位值（`RV`）；`GST` 高 16 位为退出码 `WEXITSTATUS(rv)`、低 16 位为终止信号 `WTERMSIG(rv)`（例如低 16 位 `000B` = 11 = SIGSEGV，`0009` = 9 = SIGKILL，`0006` = 6 = SIGABRT，`000A` = 10 = SIGBUS，`0004` = 4 = SIGILL，`0005` = 5 = SIGTRAP，`000C` = 12 = SIGSYS，`0001` = 1 = SIGHUP，`000F` = 15 = SIGTERM）；`ERP` 为 `p_exit_reason` 指针低 32 位；`LEN` 为描述长度 |
| 第 8–12 行 | `log_rows` 原有内容（`PID1`、`EXEC/CALLS`、`SVC/OTHER EC/PID1 BSD`、`LAST ERR/REGION`、`QUERY`） | 与 Z26 同一时点对照，确认用户态轨迹与最后 BSD 调用 |
| 第 13–14 行 | ` DESC5` / ` DESC6` + 各 64 字符大写文本 | 描述字符串第 257–384 个字符（6 行合计 384 字符） |

操作步骤：选 `Z27 - macOS 27.3.1 Recovery - internal NVMe read only`，短按电源确认，下一次提示按 M。等面板停住（约 15 秒无变化）后拍完整 19 行（确保第 3–7 行与第 13–14 行的字母/数字清晰、正对镜头，方便直接读出 `DESC` 文本）。如果意外进入恢复界面（没有 panic），同样拍照并打开“磁盘工具 → 显示所有设备”拍设备列表（内盘仍只读，先不要抹掉/分区）。内盘仍只读，原分区保留，独立 U 盘启动入口不变。

实测结果（[证据](evidence/denali-26c91-z27-live.json)，IMG_0350）：防覆盖保护完全生效（嵌套异常未能覆盖第 2–6、7、13、14 行）。第 2 行 `NS 00000002 CLO 0000000B CHI 00000000 CSF 22014A01 LAUNCHD`：退出原因命名空间 **2 = `OS_REASON_SIGNAL`**，subcode **11 = `SIGSEGV`**，进程名确认为 `LAUNCHD`；`CSF = 0x22014A01` 解码为 `CS_VALID | CS_KILL | CS_RESTRICT | CS_ENTITLEMENTS_VALIDATED | CS_RUNTIME | CS_NO_UNTRUSTED_HELPERS | CS_SIGNED`，其中 `CS_KILLED`（`0x01000000`）为 **0**（不是代码签名杀死）。第 7 行 `RV 0000000B GST 0000000B ERP C120A310 LEN 00000004 LAUNCHD`：`rv = 0xB`，`WTERMSIG = 11`、`WEXITSTATUS = 0`；`DESC1` 为 `NONE`（信号退出原因无 `EXIT_REASON_USER_DESC` kcdata 项，`exit_reason_get_string_desc` 返回 NULL 回退 `"none"`）。第 1 行 `PANIC CALL 052F2500 FORMAT 00280811`：`0x00280811` 格式串逐字节为退出原因 panic 格式串且全 `__TEXT_EXEC` 唯一 `adrp/add` 引用位于 `_proc_prepareexit.cold.1+0x68`（`bl _panic_with_options` 在 `0x052F25CC`，`mov w2, #8224` 在 `0x052F25C8`）；`CALL 052F2500` 落在 `_exit_with_reason.cold.2+0x38`（已反汇编核实为 `KERNEL_DEBUG_CONSTANT` 提交退出原因的 `_kernel_debug` 跟踪尾调用块，并非 panic 调用指令），说明 `panic_caller` 展开器取到了非调用返回帧槽。第 0/8/9/10/11/12 行：`S240 INIT EXEC RETURNED`、`IO 11`、`IRQ 0x1BD8`、`INFO 5`、`PID1=5`、`EXEC 0x20010000`、`CALLS 0x163`（355，Z26 为 356）、`SVC 0x1A2`（418，Z26 为 419）、`OTHER EC 0x24000379`（`last_ec=0x24` = EL0 数据异常，`other_count=889`）、`PID1 BSD 0x004A0000`（`mprotect` 返回 0）、`QUERIES 16`、`MIB 0x000100A8`；Z21 的非法 VA pmap panic 未出现。第 18 行 `I BLOCK` 为 `0x0000000F`（时序微差），其余 AES/Image4/三星行与 Z26 相同。据此构建 Z28（见顶部待实测章节）。

## 已实测 · Z26 · 跳过闭源 Bastion 的可选 transient profile 查找，让 launchd exec 继续推进

[Z25 实机](evidence/denali-26c91-z25-live.json)（IMG_0347）确认 Z25 的栈缓存自愈生效：坏头 `0xFFFFFFFA72F79000`（低 15 位 0x1000）在读取 `stack.next` 前被拒绝并清空链表，Z24 的 `_stack_alloc_try` PAC 陷阱没有再发生；启动从 `init_stage` 1 推进到 `init_stage` 4，进入 launchd 第 1 次尝试 `/sbin/launchd`（S240 `EXEC ATTEMPT`，`IO` 0x11、`IRQ` 0x1096，`INFO` 与 `exec_stage` 均为 `0x10010000`）。随后在执行 `_exec_handle_sugid` 的 MAC label 更新时，Sandbox 的 `_sb_evaluate_internal` 调用闭源函数 `_bastion_profile_retain_transient`，在 `+0x30` 的 `autda x16, x17` 触发内核 PAC 失败（`FAULT PC 045D61D4 ESR 72000002`，ASDA）：

- x16（KOBJ）= `0`、KHI = `004B30C0`，即 `bastion_globals[0]` 槽内原始 64 位值为 `0x004B30C0_00000000`；x17（X17 低 32 位 `0C7C72D0`）为 `g = &_bastion_globals[0]`。
- policy 初始化（`_hook_policy_init` 一带）用 `pacda(0, g | (0x8DC8 << 48))` 把槽 0 初始化为**签名 NULL**（非 0 高 32 位是签名位，低 32 位应为 0 且 `xpacd` 后为 0）。实际读到的是 `xpacd` 后为 `0x00000040_00000000` 的值：非 0、非规范地址，认证必然失败。
- 这是第三次同形态指针槽破坏：Z23 端口 `iol_pointer` = `0x0012C540_00000000`、Z24 栈链 `stack.next` = `0x000BA7C0_00000000`、本次 `bastion_globals[0]` = `0x004B30C0_00000000`——低 32 位全 0、低 38 位全 0 仅 bit 38 为 1（低 39 位均为 `2^38` 的整数倍），出现在三个互不相关的子系统里，属于随 Z22 39 位用户 pmap 改动出现的结构性内存/指针破坏，根因仍未定位。
- 在 PID 1 首次 exec 时，任何用户态进程都还来不及注册 Bastion profile，因此 `_bastion_profile_retain_transient` **本来就应返回 NULL**（它自己的 `cbz x16` 分支就是返回 NULL 并解锁），调用方 `_sb_evaluate_internal+0xFC`（`cbz x0` 跳到 `+0xFC` 后的非 profile 分支）显式处理了 `NULL` 返回。14 帧 CALL/CALL2 链已逐条对照 `bl`/`blraa` 调用图验证（`c2` 为 `_mac_cred_label_update_execve+0x10C` 处的间接调用返回地址 `0x0520B068`，末端为 `_bsd_ast+0x334`）。

Z26 保留全部 Z25 改动（栈缓存 `xpacd` + 基址校验 + 链表头自愈），另外：

- Bastion 为闭源（XNU 源码树内无对应源文件），因此对链接后的 `kernel.macho` 中 `_bastion_profile_retain_transient` 做 **post-link 二进制补丁**：在原函数 `+0x20`（原互斥锁获取之后）覆盖 18 条指令（72 字节，原字节逐一核对）：不再执行 `autda`，而是用 `ldr` 读取 `g = _bastion_globals`、`raw = *g`，用 `xpacd` 计算去签名值 `strip`，连同调用计数一起写入 `stack.c` 中新导出的可写 `__DATA` 全局数组 `denali_bastion_diag[8]`（`diag[0]`=raw、`diag[1]`=strip、`diag[2]`=g、`diag[3]`=调用次数）；随后 `b` 到原函数 `+0x68` 的 `mov x19, #0` 正常返回分支，走原有解锁与 `retab` 返回 `NULL`（保持 `x20` 等 callee-saved 寄存器语义不变）。
- 二进制补丁只改 `kernel.macho` 与 `verified.json` 中对应 sha256；`bytes` 大小不变，`kernel.macho.trustcache`（`73c0deb1…`）与 `mach.development.bcm2837` 完全不变，`dual_panel.verify` / `loader.pinned` / 启动信任缓存全部原样通过。内核 sha256 `b2ae6789638bc5045ba6955c1d1ecee5f7df2ae304a268b32609eec7e6aec4c9`（`142868480` 字节），bundle sha256 `04cf218070cf2dcead5c23a0f0b6529f24e3b8ed5b797a6de91dfddc362873dc`，291 条链接分支不变。
- 驱动、I/O、只读三星策略与启动参数不变，内盘仍只读（`internal_writes_enabled=false`）。见[构建回执](evidence/denali-26c91-z26-build.json)与[介质回执](evidence/denali-26c91-z26-usb.json)（已只读写入 SanDisk 并自动弹出）。

| 面板字段 | Z26 预期 | 含义 |
| --- | --- | --- |
| 第 0 行 | 若 Bastion 绕过成功：进入 `S240 EXEC RESULT`（INFO 0x2001xxxx）或恢复界面；若仍 exec 失败则显示 `EXEC FAIL ERRNO`（INFO 0x6xxxxxxx，读取 errno） | launchd 的 MAC label 更新是否继续完成、PID 1 是否启动用户态 |
| 第 1 行 FAULT | 若再出现 PAC 陷阱，记录新 PC/LR/ESR；若不再出现且进入安装界面则不会再有红字 FAULT | 定位下一个故障点 |
| 第 14 行（故障时） | ` BSN  RHI xxxxxxxx RLO xxxxxxxx SHI xxxxxxxx CNT xxxxxxxx` | `bastion_globals[0]` 原始值高/低 32 位、设备 `xpacd` 去签名值高 32 位、函数调用次数（若 `CNT`>0 且 `RHI/RLO` 复现 `004B30C0`/`00000000`，说明该槽损坏是确定性的） |
| 第 13 行 | 帧数 >7 时仍为 ` CALL2` 调用链；帧数 ≤7 时为 ` STK  EVT/CNT/OK/RST` | 新故障的调用链或栈缓存自愈计数 |
| 第 14 行（正常面板） | ` STK  EVT xxxxxxxx CNT xxxxxxxx OK xxxxxxxx RST xxxxxxxx` | 栈缓存自愈计数（`EVT`/`RST` 表示又拦下坏栈头） |

选 `Z26 - macOS 27.3.1 Recovery - internal NVMe read only`，短按电源确认，下一次提示按 M。若面板停住或出现红字 FAULT，等约 15 秒再拍顶部彩条和完整 19 行（重点第 0、1–6、13、14 行）；若进入恢复界面，打开“磁盘工具”，选择“显示所有设备”（注意内盘目前仍是只读策略，先只拍设备列表，不要点抹掉/分区），把界面拍下来。内盘仍只读，原分区保留。

实测结果（[证据](evidence/denali-26c91-z26-live.json)，IMG_0349）：Bastion 非陷阱补丁完全生效（`BSN CNT = 0x7D` = 125 次调用零 PAC 陷阱，槽 0 原始 `0x0039E740_00000000`、`xpacd` 高 32 位 `0x00000040`），launchd 成功 exec 并进入用户态（`S240 INIT EXEC RETURNED`、`INFO=5`、`PID1`/`STG` = 5、`exec_stage = 0x20010000`、`ROLES = 1`），用户态轨迹与 Z18–Z21 逐计数一致（`CALLS = 0x164`、`SVC = 0x1A3`、`OTHER EC = 0x24000379`、`QUERIES = 0x10`、最后 sysctl `MIB = 0x000100A8` 步骤 10 返回 0），且 Z21 的 496 GiB xzone 非法 VA pmap panic 未再发生。但随后 PID 1 终止并进入 `proc_handle_critical_exit` 的退出原因 panic（第 1 行 `PANIC CALL 052F1960 FORMAT 00280751` = `_proc_prepareexit.cold.2` 调 `_panic_with_options`，格式串为 `"%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s"`，`p->p_exit_reason != OS_REASON_NULL`）。`PID1 BSD = 0x004A0000`（`mprotect(74)` 返回 0，非 `exit(1)`），`REGION = 0x01260000`（`shared_region_check_np` 返回 0），`SPAWN = 0`，`LAST ERR = 0x02170005`（535 号 err 5）。首次 panic 之后发生二次异常（`fleh_invalid_stack` → 嵌套 panic → kdp/`_DebuggerCall`），`denali_fault_state` 因缺少 `panic_drawn` 检查覆盖了第 2–6、13、14 行。其余行：软件 AES `1/1/1/1`；`DEFAULTS 1 APPLE4 2 IMAGE4 2 AES WAIT 4`；三星 `SSD/WHOLE/BSD/ACCESS` 仍为 0；`I WAIT 04000019 I BLOCK 0000000E`。据此构建 Z27（见顶部待实测章节）。

## 已实测 · Z25 · 让 per-CPU 栈缓存去签名并自愈，避免损坏的栈基址再次触发 PAC 陷阱

[Z24 实机](evidence/denali-26c91-z24-live.json)（IMG_0346）确认 Z24 的 kobject 回收改动生效：Z22/Z23 的端口 PAC 陷阱没有再出现，启动越过 `bsd_init()` 进入 PID 1 线程 `bsdinit_task()`（S240 `PID 1 THREAD`，`init_stage`=1，exec 钩子未触发故 `exec_stage`=0）。但调度器在给一个尚无内核栈的线程分配栈时触发新的内核 PAC 失败：`_stack_alloc_try+0x4C` 的 `autda x16, x17`（ESR 0x72000002，ASDA，判别式 0xCC48 = `ptrauth_string_discriminator("stack.next")`），调用链 `_stack_alloc_try+0x4C ← _thread_invoke+0x1DC ← _thread_block_reason+0x188 ← _thread_preempted_in_kernel+0x1C ← _ml_set_interrupts_enabled_with_debug+0xE0 ← _Call_continuation+0x60`。此时 x0=0 是 CPU0 的 per-CPU 基址（不是端口），x8 低 32 位 `0x0C8D8F00` 即 `_percpu_slot_stack_cache`；缓存头 `cache->free` 低 32 位 `0xF9599000` 不是合法栈基址（内核栈来自 0x8000 对齐分配加 2 页保护页，合法基址低 15 位应为 0x2000；当前线程 SP `0x????F940CDD0` 反推基址 `0x????F940A000` 合法），且头栈的 `stack.next` 槽（head + 0x4000 − 8）保存的原始值 `0x000BA7C000000000` 低 32 位为 0，与 Z23 的 `iol_pointer`（`0x0012C54000000000`）同一形态：已签名内核指针在内存中被写坏了低 32 位，而不是签名错误。

Z25 保留全部 Z24 改动，重新编译 `stack.c`（`EXTRA` 追加 `('stack','stack.c',OBJ)`）：

- `stack_get_next()` 不再用 `ptrauth_auth_data`（`autda`）认证：改用 `__builtin_ptrauth_strip(…, ptrauth_key_process_independent_data)`（`xpacd`）去签名，若结果非 0 且不是合法栈基址（规范内核范围 `0xffffffc000000000..0xffffffffffffffff`，且 `(base & stack_addr_mask) == ptoa(2)`）则记下原始槽值并返回 0（链表结束），不再陷阱；
- 所有链表头先校验再解引用：`stack_alloc_try()` 的 `cache->free` 与 `stack_free_list`、`stack_alloc_internal()` 的 `stack_free_list`、`stack_free_stack()` 的 `cache->free`/`stack_free_list` 与入链的 `stack` 本身、`stack_collect()` 的 `stack_free_list`；头不合法时记录并清空该链表（`free=0,count=0`），`stack_alloc_try()` 于是回退到 `thread->reserved_stack` 或返回 FALSE 让 `thread_invoke` 把线程排入队列、由 `stack_alloc()`（`thread_stack_queue_invoke`）经 `stack_alloc_internal()` 走 `kernel_memory_allocate` 分配新栈；
- 诊断全局量（`stack.c` 定义、`ArmCpu.cpp` 读取）：`denali_stack_bad_head`（被拒头/栈的完整 64 位）、`denali_stack_bad_next`（被拒 next 槽原始 64 位）、`denali_stack_events`（拒绝次数）、`denali_stack_count`（拒绝时的 count）、`denali_stack_ok`（已校验放行的栈数）、`denali_stack_resets`（清空链表次数）。正常面板第 14 行改为 ` STK  EVT/CNT/OK/RST`；故障时第 13 行在帧数 ≤7 时显示同一组 STK 计数，第 14 行显示 ` STK  HDHI/HDLO/NXHI/NXLO`（坏头与坏 next 的高/低 32 位）。

驱动、I/O、只读三星策略与启动参数不变；信任缓存、ADT 与 Z24 相同，内盘仍只读。见[构建回执](evidence/denali-26c91-z25-build.json)与[介质回执](evidence/denali-26c91-z25-usb.json)（已只读写入 SanDisk 并自动弹出）。

| 面板字段 | Z25 预期 | 含义 |
| --- | --- | --- |
| 第 0 行 | 若自愈成功：从 `S240 PID 1 THREAD` 推进到 `S240 EXEC ATTEMPT/EXEC RESULT/EXEC FAIL ERRNO` 等，INFO 见 0x1xxxxxxx/0x2xxxxxxx/0x6xxxxxxx | 调度器栈分配不再陷阱，PID 1 线程得以运行并执行 launchd |
| 第 1 行 FAULT | 若仍失败：PC/LR/ESR 随新故障点变化；若不再出现，说明栈缓存路径不再触发 PAC 陷阱 | |
| 第 13 行 | 帧数 ≤7 时显示 ` STK  EVT xxxxxxxx CNT xxxxxxxx OK xxxxxxxx RST xxxxxxxx`；否则仍为 ` CALL2` 帧 | EVT>0 表示栈缓存损坏复发并被拦下；OK 表示放行的栈数 |
| 第 14 行（故障时） | ` STK  HDHI xxxxxxxx HDLO xxxxxxxx NXHI xxxxxxxx NXLO xxxxxxxx` | 被拒头与被拒 next 槽的完整 64 位值 |
| 第 14 行（正常面板） | ` STK  EVT xxxxxxxx CNT xxxxxxxx OK xxxxxxxx RST xxxxxxxx` | 同上计数 |

实测结果（[证据](evidence/denali-26c91-z25-live.json)，IMG_0347）：栈缓存自愈生效——第 14 行 `STK HDHI FFFFFFFA HDLO 72F79000`、`NXHI/NXLO = 0`（坏头 `0xFFFFFFFA72F79000` 低 15 位 0x1000，在读取 `stack.next` 前即被拒绝，未发生 `_stack_alloc_try` PAC 陷阱），启动从 `init_stage` 1 推进到 4，进入 `/sbin/launchd` 第 1 次尝试（`S240 EXEC ATTEMPT`，`IO` 0x11、`IRQ` 0x1096，`INFO`/`exec_stage` 0x10010000）。随后在 `_bastion_profile_retain_transient+0x30` 的 `autda x16, x17` 发生内核 PAC 失败（`PC 045D61D4`，`LR FFFFFFFF` 为残留值，`ESR 72000002` ASDA；`PORT` 00000000 / `TYPE` 00000018 / `IOB` 0 / `KOBJ` 0；`X17` 0x0C7C72D0、`X8` 0x08A7F000、`SCTL` 0xFC54799D、`CPSR` 0x00400204；`KHI` `004B30C0`、`IOLP`/`X1` 0、`STG` 4；`SP` 0x…`38DFC1C0`、`FP` 0x…`38DFC1D0`、`X10` 2、`X3` 0x…`38DFC140`）。第 4/13 行 14 帧链经 `bl`/`blraa` 核对为 `_bastion_profile_retain_transient+0x30 ← _sb_evaluate_internal+0xFC ← _hook_cred_label_update_execve+0x5B4 ← _mac_cred_label_update_execve+0x10C ← ___kauth_proc_label_update_execve_block_invoke+0x60 ← _kauth_cred_proc_update+0xC8 ← _kauth_proc_label_update_execve+0x90 ← _exec_handle_sugid+0x158 ← _exec_mach_imgact+0x7D4 ← _exec_activate_image+0x5EC ← ___mac_execve+0x180 ← _load_init_program_at_path+0x15C ← _load_init_program+0x1C4 ← _bsdinit_task+0x94`（最外显示帧为 `_bsd_ast+0x334`）。根因字段 `bastion_globals[0]` 为 `0x004B30C0_00000000`（初始化预期为签名 NULL），属第三次低 32 位清零型指针槽损坏（另两次为 Z23 `0x0012C540_00000000`、Z24 `0x000BA7C0_00000000`）。其余行：软件 AES `AES/KAT/INTERFACE/REGISTER = 1/1/1/1`；`DEFAULTS 1 APPLE4 2 IMAGE4 2 AES WAIT 4`；三星 SSD/WHOLE/BSD/ACCESS 仍为 0（尚未初始化存储驱动），`I WAIT 04000019 I BLOCK 0000000E` 表明 I/O 等待仍在推进。据此构建 Z26（见顶部待实测章节）。

## 已实测 · Z24 · kobject 回收不再陷阱，但调度器栈缓存交出了损坏的栈

[IMG_0346](evidence/denali-26c91-z24-live.json) 显示 Z24 到达 S240 `PID 1 THREAD`（`init_stage`=1，`exec_stage`=0），随后在 `_stack_alloc_try+0x4C` 触发内核态 PAC 失败；照片由操作者以 JPEG 提供（1440×1080，画面旋转 180°，转录前已转正），顶部彩条未解码，19 行由照片转录并与[构建回执](evidence/denali-26c91-z24-build.json)、[介质回执](evidence/denali-26c91-z24-usb.json)核对。

| 实机字段 | 读数 | 含义 |
| --- | --- | --- |
| 头部 | `S240 PID 1 THREAD` / IO 00000011 / IRQ 000006D7 / INFO 00000001 | `init_stage`=1：`bsd_init()` 已返回，PID 1 线程进入 `bsdinit_task()`（`ux_handler_setup()` 完成之前）；exec 钩子未触发，`exec_stage`=0 |
| 第 1 行 FAULT | `PC 049CC9F8 LR FFFFFFFF ESR 72000002` | PC = `_stack_alloc_try+0x4C`；LR 为陈旧值（不在内核文本范围）；EC 0x1C PAC_FAIL、ISS 2（ASDA，data key A） |
| 第 2 行 | `PORT 00000000 TYPE 12AEAC10 IOB 00000000 KOBJ 00000000` | x0=0 是 CPU0 per-CPU 基址，不是端口，此行对本次故障没有端口含义；x2=0x12AEAC10 为无关寄存器 |
| 第 3 行 | `X17 F9599000 X8 0C8D8F00 SCTL FC54799D CPSR 204003C4` | x8 低 32 位 = `_percpu_slot_stack_cache`；x17 低 32 位 = 栈基址低 32 位，判别式 0xCC48 |
| 第 4 行 | `CALL 049BEB5C 049BDAE4 0497124C 04BA4070 04BA2860` | `_thread_invoke+0x1DC`、`_thread_block_reason+0x188`、`_thread_preempted_in_kernel+0x1C`、`_ml_set_interrupts_enabled_with_debug+0xE0`、`_Call_continuation+0x60` |
| 第 5 行 | `KHI 000BA7C0 IOLP 00000000 X1 F9599000 STG 00000001` | 槽内原始 `stack.next` = `0x000BA7C0_00000000`（低 32 位为 0）；x1 = `cache->free` 低 32 位 `0xF9599000`；`init_stage`=1 |
| 第 6 行 | `SP F940CDD0 FP F940CE00 X10 00000C10 X3 F940CD90` | 当前线程 SP/FP 同一 0x8000 窗口，SP 已用 0x2DD0；x10=0xC10 未解释 |
| 第 13 行 | ` CALL2` | 无更多帧（共 6 帧） |
| 第 14 行 | `PHI 00000000 PLO 00000000 SLH 00000040 SLL 00000000` | 设备对 `x16` 做 `xpacd` 得 `0x00000040_00000000`；主机 arm64e 对同值结果为 `0x000027C0_00000000`（差异记入证据 `limits`） |

结论：Z24 的 kobject 非陷阱回收与 exec errno 钩子都未触发（没有 IPC 端口 PAC 故障，启动越过 `bsd_init()` 到 `bsdinit_task()`），但调度器在 `_thread_invoke+0x1D8` 为 `thread->kernel_stack == 0` 的线程调用 `stack_alloc_try()` 时，per-CPU 栈缓存（CPU0 基址 0）交出的头 `0x????F9599000` 不是合法栈基址：内核栈由 `kernel_memory_allocate(…, kernel_stack_size + ptoa(3), stack_addr_mask=0x7FFF, …)` 分配后再 `stack += ptoa(2)`，基址必为 0x2000 mod 0x8000（当前线程 SP 0x????F940CDD0 反推基址 0x????F940A000 合法），而 `0xF9599000 & 0x7FFF = 0x1000`；且该头栈的 `stack.next` 槽原始值 `0x000BA7C0_00000000` 低 32 位为 0。Z23 的端口 `iol_pointer`（`0x0012C540_00000000`）与本次 `stack.next` 是不同结构、不同字段的同一形态：已签名内核指针在内存中低 32 位被清零。Z22、Z23、Z24 分别在 PID 1 启动/exec 阶段的不同指针结构上失败，说明随 Z22 的 39 位用户 pmap 改动出现的回归不是单点；根因仍未定位。Z25 已写入 SanDisk 并弹出（[构建回执](evidence/denali-26c91-z25-build.json)、[介质回执](evidence/denali-26c91-z25-usb.json)），用于让栈缓存去签名、校验并自愈，并记录坏头/坏 next 以判断损坏是否复发。

## 已实测 · Z23 · PAC 失败的操作数与调用帧：exec 失败清理时端口 label 指针异常

[IMG_0345](evidence/denali-26c91-z23-live.json) 显示 Z23 在 S240 的 exec attempt 1（INFO 10010000，`/sbin/launchd`）触发内核态 PAC 失败；照片由操作者以 HEIC 提供（画面旋转 180°，转录前已转正），顶部彩条未解码，19 行由照片转录并与[构建回执](evidence/denali-26c91-z23-build.json)、[介质回执](evidence/denali-26c91-z23-usb.json)核对。

| 实机字段 | 读数 | 含义 |
| --- | --- | --- |
| 头部 | `S240 EXEC ATTEMPT` / IO 00000011 / IRQ 00000F30 / INFO 10010000 | `init_stage`=4，`load_init_program` 正在执行 attempt 1（`/sbin/launchd`）；attempt 0（`/usr/appleinternal/sbin/launchd.development`）已失败并完成清理 |
| FAULT | PC 049887A8 / LR 0498887C / ESR 72000002 | `_ipc_kobject_disable_locked+0x38` 的 `autda x16, x17`（内联 `io_label_get(port)` 认证 `port->ip_object.iol_pointer`）；EC 0x1C、key ASDA；LR 为同一函数 +0x10C |
| 第 2 行 PAC | PORT 742EEF60 / TYPE 00000018 / IOB 00010211 / KOBJ 00000000 | 端口低 32 位；x2=0x18（残留寄存器）；`io_bits`：类型 0x11、状态 2 `IO_STATE_IN_SPACE_IMMOVABLE`、本次调用置上的 `io_label_lock`=1；x16 低 32 位为 0 |
| 第 3 行 PAC | X17 742EEF60 / X8 000063CE / SCTL FC54799D / CPSR 80400204 | 判别式低 32 位等于端口低 32 位；x8=0x211+0x61BD=0x63CE；`SCTLR_EL1` 的 EnIA/EnIB/EnDA 置位（PAC 陷阱开启）；EL1、DAIF 全屏蔽 |
| 第 4 行 CALL | 0498890C 0498A7FC 049D4AA8 04EF4CC4 04EF537C 04EF515C 04EBAA68 | `_ipc_kobject_disable+0x28`、`_ipc_task_disable+0x58`、`_task_terminate_internal+0xF0`、`___mac_execve+0x31C`、`_load_init_program_at_path+0x15C`、`_load_init_program+0x1C4`、`_bsdinit_task+0x94` |
| 第 5 行 PAC | KHI 0012C540 / IOLP 00000000 / X1 00000011 / STG 00000004 | 原始 `iol_pointer` 高 32 位 0x0012C540、低 32 位 0 → `0x0012C54000000000`；x1=kotype 0x11=`IKOT_TASK_CONTROL`；`init_stage`=4 |
| 第 6 行 PAC | SP 75804A70 / FP 75804A90 / X10 00000211 / X3 75804A20 | 内核栈；x10 低 32 位=加锁前的 `io_bits` 0x211（`io_references`=0，端口无发送权） |
| 第 13 行 CALL2 | 04F1AC28 0497139C 04B9CD88 04B9CB1C 04BA2870 | `_bsd_ast+0x334`、`_ast_taken_user+0x130`、`user_take_ast+0xC`、`_thread_bootstrap_return+0x4`、`_Call_continuation+0x70` |
| 其余 | 第 7–12、14–18 行与 Z22 同源（GOP 0/0xA/0/0x10001、SAM 1/4/0x01010001/0x04000000、AES 1/1/1/1、DEFAULTS 1/2/2/4、A WAIT 04000000 A BLOCK 1 I WAIT 04000019 I BLOCK 0xE） | 显示、输入、AES 与等待状态未变 |

结论：exec attempt 1 返回错误后，`exit_with_error` 调用 `task_terminate_internal(new_task)` → `ipc_task_disable` → `ipc_kobject_disable(kport, IKOT_TASK_CONTROL)` → `ipc_kobject_disable_locked`；内联 `io_label_get` 认证端口 label 指针时失败。端口本身是真实的任务控制端口（类型 0x11、不可移动状态、`io_references` 0），判别式与端口地址一致，但槽内保存的 `iol_pointer` 为 `0x0012C54000000000`：低 48 位 `0xC54000000000` 不是规范内核地址，也不是签名 NULL 的低 48 位全 0 形态。Z22（`ipc_kobject_dealloc_port_and_unlock+0xD0` 的 `ip_kobject`）与 Z23（`ipc_kobject_disable_locked+0x38` 的 `iol_pointer`）是不同端口、不同字段的同类失败，均出现在 Z22 的 39 位用户 pmap 改动之后、PID 1 启动阶段；Z20/Z21 同一阶段 exec 成功（`exec_stage` 0x20010000）。errno 未记录是因为在 `__mac_execve` 返回前就已 panic。Z24 已写入 SanDisk 并弹出（[构建回执](evidence/denali-26c91-z24-build.json)、[介质回执](evidence/denali-26c91-z24-usb.json)），用于记录 exec errno 并让回收路径不再陷阱。

## 已实测 · Z22 · 39 位用户 pmap 生效，转入内核态 PAC 认证失败

[IMG_0344](evidence/denali-26c91-z22-live.json) 显示 Z22 的 39 位用户 pmap 修复已生效：Z19–Z21 的 `_pmap_enter_options_internal` 非法 VA panic 不再出现，`bsd_init()` 返回（S237 BSD INIT COMPLETE）。照片由操作者以 HEIC 提供，顶部彩条未解码，19 行由照片转录并与[构建回执](evidence/denali-26c91-z22-build.json)、[介质回执](evidence/denali-26c91-z22-usb.json)核对。

| 实机字段 | 读数 | 含义 |
| --- | --- | --- |
| 头部 | `S237 BSD INIT COMPLETE` / IO 00000011 / IRQ 00000692 / INFO 00000000 | `bsd_init()` 已返回，用户 pmap 缺页 panic 不再出现 |
| FAULT | PC 049885D0 / LR 04988664 / ESR 72000002 | `_ipc_kobject_dealloc_port_and_unlock+0xd0` 的 `autda x16, x17`；EC 0x1C（`ESR_EC_PAC_FAIL`），key=ASDA |
| APFS | SEEN 000000FF / FOUND 000000FF / COUNT 0000005D / MEDIA 001CFC61 | 卷枚举 0xFF 项，日志槽 0x5D |
| LOG | 0005E456 0005E564 00047823 00027FD9 0003C09B 0003B991 0003BBA5 / 00045F91 0003D0E5 0003DBDF 00014B6B 00045F91 0003C09B 0003B991 | 与 Z17/Z18 相同（相对偏移未变） |
| SAM / EXEC / SAMPLE | PID1 00000001；EXEC/CALLS/ROLES/FRAMES 全 0；SVC/OTHER EC/PID1 BSD 全 0 | `bsdinit_task` 刚到 stage 1（`process_name`/`ux_handler_setup` 之间），launchd 未启动 |
| 其余 | BASE 1/FFFFFFFF/FFFFFFFF/04101001；LBA MISS FFFFFFFF SECTORS 0 FIRST 0003B932 SECOND 0003B967；AES 1/1/1/1；DEFAULTS 1/2/2/4；A WAIT 04000000 A BLOCK 1 I WAIT 04000019 I BLOCK 0000000E | 与 Z21 同源；`I BLOCK` 由 0 变为 0xE |

结论：`autda` 认证的是 `port->ip_kobject`（port+0x50），判别式 `blend(&port->ip_kobject, type ^ 0x5A)`；`iol_pointer` 认证已通过，因此不是端口锁或 `io_type`/`type` 不符，而是 `ip_kobject` 槽内保存的值本身认证失败（签名时类型不同、被 union 别名 `ip_nsrequest` 覆盖，或从未签名）。`handle_pac_fail` 判定为内核态后调用 `panic_with_thread_kernel_state`，Z22 的 FAULT 钩子先绘制第 1 行并置 `panic_drawn=1`，故 PANIC 行未覆盖。Z23 已写入 SanDisk 并弹出（[构建回执](evidence/denali-26c91-z23-build.json)、[介质回执](evidence/denali-26c91-z23-usb.json)），用于捕获操作数与调用帧。

## 历史 · Z22 · 39 位用户地址空间（512 GiB）

[Z21 实机](evidence/denali-26c91-z21-live.json) 的 CHAIN/CHAIN2 给出完整调用链，说明 panic 是普通用户态 EL0 同步缺页：`_fleh_synchronous → _sleh_synchronous → _handle_user_abort → _vm_fault$XNU_INTERNAL → _vm_fault_internal → _vm_fault_pmap_enter_with_object_lock → _pmap_enter_options_check → _pmap_enter_options_addr → _pmap_enter_options_internal+0xa58`，非法 VA `0x0000007BFC000000`（约 496 GiB）。Z19–Z21 的 VA（0x73FA000000 / 0x7AD2000000 / 0x7BFC000000）都是同一 455–512 GiB 区间（libmalloc xzone 的 24 GiB 范围组）的 ASLR 变体。本内核为 4 KiB 页 + `__ARM64_PMAP_SUBPAGE_L1__`，`T0SZ_BOOT=26` 使用户 pmap 上限只有 256 GiB（38 位），而 macOS 的 vm_map 上限为 47 位。

Z22 保留内核 pmap 的 38 位表（T0SZ/T1SZ 26），只给所有非内核 pmap 换用 39 位 4 KiB 页表属性 `pmap_pt_attr_4k_39`（根 L1 512 项，VA 掩码 39 位，`pmap->max = 0x8000000000`）；`pmap_switch_user_ttb` 在加载用户 TTBR0 前把 `TCR_EL1.T0SZ` 从 26 切到 25 并刷新本地 TLB，TTBR1 内核遍历不变；`sleh.c` 的 FPAC2 毒化掩码同步改为 39 位。驱动、I/O、策略与启动行为不变；信任缓存、ADT、启动参数与 Z21 相同，内盘仍只读。见[构建回执](evidence/denali-26c91-z22-build.json)与[介质回执](evidence/denali-26c91-z22-usb.json)。

| 面板字段 | Z22 预期 | 含义 |
| --- | --- | --- |
| 第 1 行 PANIC | 不再出现（若仍出现，CALL/FORMAT 随内核偏移变化） | 用户 pmap 上限已扩到 512 GiB |
| 第 2 行 MAP | 若仍 PANIC：VA / PMAP / K 或 U / MAX 0000008000000000 / ZERO 或 LOW 或 HIGH 或 OTHER | 39 位用户上限 |
| 第 3–4 行 CHAIN / CHAIN2 | 若仍 PANIC：16 个内核返回地址偏移 | 定位新的失败点 |
| 第 5–18 行 | 继承 Z21 面板 | AES、SSD、DEFAULTS 等同前 |

（Z22 已实测，见上一节；本段保留为当时的面板预期。）

## 已实测 · Z21 · PAC 去签名后得到完整调用链

[Z20 实机](evidence/denali-26c91-z20-live.json)显示 `MAP VA 0000007AD2000000 PMAP FFFFFFF771C52B78 U MAX 0000004000000000 HIGH`：pmap 是真实的用户 pmap，上限 256 GiB（38 位用户 VA），非法 VA 远超上限。栈范围修正生效，第 3 行回退打印 `CHAIN FP FFFFFFF2865AC710 NEXT FFFFFFF2865AC730 LR 0000E6F00C28A664`：FP 与 NEXT 都是有效的内核栈地址，但保存的 LR 只按 48 位掩码，arm64e 的 `pacibsp` 把 PAC 位留在第 47–40 位，真实返回地址 `0xfffffff00c28a664`（`_panic+0x3c`，即调用 `panic_trap_to_debugger` 的位置）被读成 `0x0000E6F00C28A664`，未通过内核文本范围检查，CHAIN 仍为空。

Z21 只改显示钩子：对首帧和每个遍历帧的保存 LR 先用 `__builtin_ptrauth_strip(ptr, 0)`（XPACI，XNU 同款写法）去签名，再与完整内核文本基址 `0xfffffff007004000` 比较并记录 32 位偏移。驱动、I/O、策略与启动行为不变；信任缓存、ADT、启动参数与 Z20 相同，内盘仍只读。见[构建回执](evidence/denali-26c91-z21-build.json)与[介质回执](evidence/denali-26c91-z21-usb.json)。

| 面板字段 | Z21 预期 | 含义 |
| --- | --- | --- |
| 第 1 行 PANIC | CALL 与 FORMAT 随内核偏移变化 | 同一 pmap 非法 VA 检查 |
| 第 2 行 MAP | VA / PMAP / K 或 U / MAX 十六进制 / ZERO 或 LOW 或 HIGH 或 OTHER | 与 Z20 相同 |
| 第 3 行 CHAIN | 8 个 8 位十六进制偏移；若仍为空则为 FP / NEXT / LR（已去签名） | 帧指针链最早的 8 个内核返回地址（相对 0xfffffff007004000） |
| 第 4 行 CHAIN2 | 8 个 8 位十六进制偏移 | 后续 8 个返回地址 |

[Z21 实机](evidence/denali-26c91-z21-live.json) 已确认：PAC 去签名生效，MAP 行 `VA 0000007BFC000000 PMAP FFFFFFF6B5B6E9A8 U MAX 0000004000000000 HIGH`，CHAIN = `05286664 04B7BFAC 04B7D4F0 04A7DDA4 04A80018 04A82BFC 04A84030 04B9D424`，CHAIN2 = `052C6C7C 04B9C874`，与 Z21 内核符号逐项吻合（`_Assert+0x0`、`_pmap_enter_options_internal+0xA58`、`_pmap_enter_options_addr+0x94`、`_pmap_enter_options_check+0xE8`、`_vm_fault_pmap_enter_with_object_lock+0x250`、`_vm_fault_internal+0x2A9C`、`_vm_fault$XNU_INTERNAL+0x48`、`_handle_user_abort+0x138`、`_sleh_synchronous+0x4E8`、`_fleh_synchronous+0x18`）。根因是用户态缺页落在 455–512 GiB 的 xzone 区间而 38 位用户 pmap 上限只有 256 GiB，修复见 Z22。

## 已实测 · Z20 · 显示 pmap->max，调用链因 PAC 未去除仍为空

[IMG_0341](evidence/denali-26c91-z20-live.json) 显示 Z20 的 `pmap->max` 与原始帧诊断。照片由操作者以 JPEG 提供，顶部彩条未解码，19 行由照片转录并与[构建回执](evidence/denali-26c91-z20-build.json)、[介质回执](evidence/denali-26c91-z20-usb.json)核对。

| 实机字段 | 读数 | 含义 |
| --- | --- | --- |
| PANIC | CALL 04B7BFB0 FORMAT 0022D714 | Z20 内核 `_pmap_enter_options_internal+0xa58` 的非法 VA 检查 |
| MAP | VA 0000007AD2000000 / PMAP FFFFFFF771C52B78 / U / MAX 0000004000000000 / HIGH | 用户 pmap 上限 256 GiB（38 位），VA 远超上限 |
| CHAIN（回退） | FP FFFFFFF2865AC710 / NEXT FFFFFFF2865AC730 / LR 0000E6F00C28A664 | 栈范围修正生效；LR 仅按 48 位掩码，PAC 位未去除（真实返回地址 0xfffffff00c28a664 = _panic+0x3c） |
| CHAIN2 | 空 | 无更多条目 |
| AES / DEFAULTS / EXEC | 1/1/1/1；1/2/2/4；20010000 / 0x164 / 1 / 0 | 软件 AES 与用户态阶段同前 |
| IRQ / I BLOCK | 000018D1 / 0000000F | 计数器变化 |

Z20 证实非法映射的目标是 256 GiB 上限的用户 pmap，栈范围修正让第一帧可读；剩下只差 PAC 去签名。Z21 已写入 SanDisk 并弹出（[构建回执](evidence/denali-26c91-z21-build.json)、[介质回执](evidence/denali-26c91-z21-usb.json)），等待实机测试。

## 已实测 · Z19 · 显示 pmap 非法地址参数，调用链为空

[IMG_0340](evidence/denali-26c91-z19-live.json) 显示 Z19 的显示钩子在第 1–2 行给出 panic 参数，CHAIN 与 CHAIN2 为空。照片由操作者以 JPEG 提供，顶部彩条未解码，19 行由照片转录并与[构建回执](evidence/denali-26c91-z19-build.json)、[介质回执](evidence/denali-26c91-z19-usb.json)核对。

| 实机字段 | 读数 | 含义 |
| --- | --- | --- |
| PANIC | CALL 04B7BF68 FORMAT 0022D714 | Z19 内核中 `_pmap_enter_options_internal+0xa58` 的非法 VA 检查（与 Z18 同一处，偏移随内核移动） |
| MAP | VA 00000073FA000000 / PMAP FFFFFFF4D7AC06A0 / U / HIGH | 非法 VA 页对齐；pmap 为用户 pmap；VA ≥ pmap->max |
| CHAIN / CHAIN2 | 空 | 帧指针遍历的栈地址阈值过高（要求 ≥ 0xfffffff000000000），未记录到返回地址 |
| AES / DEFAULTS / EXEC | 1/1/1/1；1/2/2/4；20010000 / 0x164 / 1 / 0 | 软件 AES 与用户态阶段与 Z18 相同 |
| IRQ / OTHER EC / A BLOCK | 000018CF / 24000376 / 00000001 | 计数器与 Z18 略有变化 |

Z19 的钩子工作正常：内核试图向用户 pmap 映射 `0x73FA000000` 并触发 HIGH 检查。调用方未记录到，Z20 已修正栈范围并增加 `pmap->max` 与原始帧诊断，已写入 SanDisk 并弹出，等待实机测试。

## 已实测 · Z18 · 软件 AES 注册成功，进入用户态后 pmap 非法地址 PANIC

[IMG_0339](evidence/denali-26c91-z18-live.json) 显示 S240 INIT EXEC RETURNED，并在第 1 行出现 PANIC。照片由操作者以 JPEG 提供，顶部彩条未解码，19 行由照片转录，并与[构建回执](evidence/denali-26c91-z18-build.json)、[介质回执](evidence/denali-26c91-z18-usb.json)核对。

| 实机字段 | 读数 | 含义 |
| --- | --- | --- |
| AES / KAT / INTERFACE / REGISTER | 00000001 / 00000001 / 00000001 / 00000001 | 探针成功，块模式 KAT 与接口自检通过，软件 AES 服务已注册 |
| DEFAULTS / APPLE4 / IMAGE4 / AES WAIT | 1 / 2 / 2 / 4 | AppleImage4 与 Image4 进入第 2 阶段，AES 等待计数 4 |
| EXEC / CALLS / ROLES / FRAMES | 20010000 / 00000164 / 1 / 0 | 用户态阶段 INIT EXEC RETURNED，launch 调用 0x164 次、1 个角色，无图形帧 |
| SVC / QUERIES / PATH | 000001A3 / 0x10 / KERN.DYLD_FLAGS | PID 1 已发起 0x1A3 次系统调用与 0x10 次 sysctl 查询，最后查询 kern.dyld_flags |
| PANIC | CALL 04B7BE5C FORMAT 0022D6F6 | `_pmap_enter_options_internal+0xa58` 的非法 VA 检查失败 |

Z17 的接口自检修正生效：软件 AES 服务注册成功，AppleImage4 不再因加密失败阻塞，系统进入用户态并运行到 sysctl 查询之后，才在 pmap 映射非法地址时 panic。尚未进入恢复界面或磁盘工具。Z19 已写入 SanDisk 并弹出（[构建回执](evidence/denali-26c91-z19-build.json)、[介质回执](evidence/denali-26c91-z19-usb.json)），等待实机测试。

## 已实测 · Z17 · 接口自检失败，软件服务未注册

[IMG_0338](evidence/denali-26c91-z17-live.json) 在 S240 USER STARTUP SAMPLE 停止，没有 PANIC。照片由操作者以 JPEG 提供，顶部彩条未解码，各行由照片转录并与[构建回执](evidence/denali-26c91-z17-build.json)、[介质回执](evidence/denali-26c91-z17-usb.json)核对。

| 实机字段 | 读数 | 含义 |
| --- | --- | --- |
| AES / KAT / INTERFACE / REGISTER | FFFFFFFA / 2 / 2 / 0 | 探针在第 6 步失败（start 返回 false）；块模式 KAT 通过，接口自检执行后失败；服务未注册 |
| DEFAULTS / APPLE4 / IMAGE4 / AES WAIT | 1 / 1 / 0 / 3 | AppleImage4 进入 start 后无限等待 IOAESAccelerator，Image4 未开始 |
| PID1 / CALLS / FRAMES | 5 / 00000028 / 0 | 有少量 BSD 调用，无图形帧，未见恢复界面或磁盘工具 |

Z17 的驱动已把 nonce selector `0x8a4` 视为支持，但服务因自检失败没有注册，所以这次没有出现 Z16 的加密失败 PANIC，AppleImage4 停在等待 AES 服务。Z18 已写入 SanDisk 并弹出。

## 已实测 · Z16 · AppleImage4 返回不支持，恢复界面启动受阻


[IMG_0337](evidence/denali-26c91-z16-live.json) 在 S237 出现 PANIC。顶部彩条 CRC16 为 0699，19 行文字均完整。[同版核对工具](tools/denali_26c91_z16_live.py)将照片与[介质回执](evidence/denali-26c91-z16-usb.json)、内核及驱动对象对应起来。

| 实机字段 | 读数 | 含义 |
| --- | --- | --- |
| REASON / UNSUP | 4 / 1 | AppleImage4 报告加密失败，文字中匹配到 IOKit 返回码 `kIOReturnUnsupported` |
| AES DONE / DENIED | 3 / 2 | 自检完成 3 次、拒绝 1 次。扣除自检后完成 0 次、拒绝 1 次 |
| NON SW / NEW DENY | 1 / 1 | 自检清零后驱动记录到不支持的非软件密钥类型 |
| PID1 / FRAMES | 0 / 0 | 此次尚未进入用户态，未见恢复界面或磁盘工具 |

Z15 与 Z16 使用相同的驱动对象、设备树、信任缓存、镜像和启动参数。照片同时记录了 AppleImage4 报错与软件驱动拒绝。驱动计数是全局统计，无法单独证明调用方、具体密钥或硬件组件。SSD 一行是采样前的初始值。此前 [Z12](evidence/denali-26c91-z12-live.json) 已实际观察到三星整盘。

**现场到此可关机。** 无需等下方白条或重跑 Z16。当前没有可提供上述请求的兼容服务，清盘也不会增加这种能力。保持三星内盘只读，原分区保留。Apple 安装器已完成项目镜像，Surface 恢复界面、磁盘工具、安装及内盘引导仍未通过。

[诊断显示](tools/denali_26c91_service_result.py)只读取已有的驱动统计。NON SW 为 1 表示软件驱动注册后观察到了它不支持的密钥类型。NEW DENY 为拒绝计数减去自检的 1 次。若服务未准备好，这两项为 FFFFFFFF。UNSUP 只在 REASON 为 4 时显示，1 表示报错文字中识别出 IOKit 的 `kIOReturnUnsupported`。0 表示没有匹配到这个固定码。没有记录密钥、请求数据或设备编号。

## 已实测 · Z15 · AppleImage4 报告加密失败

[IMG_0336](evidence/denali-26c91-z15-live.json) 的彩条通过 CRC16 核对，19 行完整。S237，CALL 025A9204，FORMAT 004EA169，REASON 4 对应加密失败。AES DONE 3、DENIED 2。已核对驱动自检会完成 3 次请求，拒绝 1 次，另有 1 次参数错误未计入。因此额外完成 0 次、额外拒绝 1 次。这个计数同时包含不支持的操作与不支持的密钥类型，单凭 Z15 无法区分。未观察到用户态或磁盘工具。

[Z15 介质](evidence/denali-26c91-z15-usb.json)保留安装盘的 Preboot 信息和原有服务处理。选 Z15，短按电源确认，下一次提示时按 M。若出现 PANIC，可以立即拍摄顶部彩条和 19 行文字，尤其是第 2、13、14 行。若无红字也未进界面，等约 15 秒再拍。进入恢复界面后，打开磁盘工具并选择“显示所有设备”。内盘仍只读。

[报错显示](tools/denali_26c91_start_status.py)在打包时核对两个固定格式和所在组件。REASON 是十六进制的短语编号，从 1 开始对应 LABELS，0 表示未能匹配。STATUS 仅用于 Z13 对应的无符号错误号。启动早期的 AES DONE 和 DENIED 分别统计已完成与因不支持的操作或密钥类型而拒绝的请求。计数包括服务本身的活动，不能单凭计数确认调用方。若有 ILOG，只记录两个组件的日志格式偏移。不打印运行时消息、密钥或输入缓冲区。

## 已实测 · Z14 · Preboot 信息可读，出现另一处启动报错

[IMG_0334](evidence/denali-26c91-z14-live.json) 顶部彩条的 CRC16 为 0699，S237。FOUND 从 9F 变为 FF，说明查询已找到新增的两个字段，不能据此确认系统接受其内容。I WAIT 为 04000019，表示启动线程已取得 AES 服务。CALL 025A9204 和 FORMAT 004EA169 位于 `com.apple.security.AppleImage4`，格式只有 `%s`，照片无法给出动态报错内容。未观察到缓存缺页，也尚未到达用户态。照片中部有反光，[读取脚本](tools/denali_26c91_z14_live.py)使用完整色带、分组测量和校验码。未识别的字符保留问号。

[Z14 U 盘](evidence/denali-26c91-z14-usb.json)保留 Z13 的内核和信任缓存。[启动元数据](tools/denali_26c91_preboot.py)从 Mac 上用 Apple 安装器制作的项目磁盘镜像读取，按 [26C91 分块清单](evidence/denali-26c91-yoga-source.json)逐块核对来源。所选系统卷组下的启动对象目录与 4,057 字节 IM4M 文件的 SHA-384 [一致](evidence/denali-26c91-preboot.json)。仅传入卷组、对象路径和清单摘要。该核对能确定源文件属于哪一个目录，不能证明 Surface 通过硬件认证。没有复制身份、密钥、策略或 NVRAM。当前只读缓存未包含该路径下的全部文件，需留意 LBA MISS。

选 Z14，短按电源确认，看到提示后按 M。若进恢复界面，在“磁盘工具”中选择“显示所有设备”，确认内置三星整盘。若出现红色 PANIC 可立即拍照，若停在文字约 15 秒，拍到彩条和完整 19 行。当前内盘只读。

## 已实测 · Z13 · 定位到 Image4 初始化

[IMG_0333](evidence/denali-26c91-z13-live.json) 显示 S237，CALL 0451597C 和 FORMAT 00C82569 都位于 `com.apple.security.Image4`。对应原始报错为 `Image4: unable to initialize magazine`，未显示具体错误号。DEFAULTS 1、APPLE4 2、IMAGE4 1、AES WAIT 4，说明观察到 AppleImage4 启动成功，Image4 启动后尚未返回。这次早于 PID 1 和整盘观察线程，不能由 SSD 行的 0 推断硬盘丢失。

[Z13 介质](evidence/denali-26c91-z13-usb.json)在 Z12 基础上恢复了 `com.apple.security.Image4` 的原有匹配信息。两个组件此前都在集合中，但只有 AppleImage4 的匹配信息保留下来。[打包核对](tools/denali_26c91_image_services.py)逐项比较两个组件和 26C91 原件。保留原始检查、服务请求以及查询返回路径。

选 Z13，短按电源确认，提示时按 M。若进入恢复界面，打开“磁盘工具”，选择“显示所有设备”，拍下设备列表。若停在文字，等 SAMPLE 至少为 0000000F，拍摄顶部彩条与完整 19 行，尤其要保留最后两行。内盘仍只读。

- DEFAULTS 显示平台驱动在设备树顶层注册的 defaults 设备数量。APPLE4 和 IMAGE4 分别跟踪两个服务在这个设备上的 start 调用。0 表示未观察到，1 表示进入，2 表示返回成功，3 表示返回失败。
- AES WAIT 显示各线程最近一次针对 IOAESAccelerator 的服务查询阶段。1 为进入，2 为准备限时等待，3 为准备不限时等待，4 为取得服务，5 为未取得服务。此项单独出现不能确定是哪个客户端。
- A WAIT 和 I WAIT 在相应服务启动线程内采样。高字节使用同一阶段表，低 16 位是服务类别，0019 对应 IOAESAccelerator。A BLOCK 和 I BLOCK 仅统计该线程在 start 期间进入调度器的次数。计数本身不能确定等待原因。

## 已实测 · Z12 · 三星整盘发布，PID 1 停在 Image4 查询

[IMG_0332](evidence/denali-26c91-z12-live.json) 的 D3 和 SAMPLE 一致，均为第 90 秒。AES、KAT、INTERFACE 和 REGISTER 均为 1，三星盘显示 7、7、7、1。第 6 次查询为 `security.mac.img4.ignition_blob`，COPY 和 MATCH 均为 0，观察到该线程在处理期间进入调度器 80,791 次。PID 1 仍为 40 次 BSD 调用，未观察到其他进程、图形帧或安装界面。没有证据表明调用已返回，无法从这张照片确定具体等待对象。

[Z12 U 盘](evidence/denali-26c91-z12-usb.json)从 Z10 直接更新。[启动包](evidence/denali-26c91-z12-build.json)包含 Z11 的软件 AES 服务和[三星整盘观察](probe/DenaliSamsungMedia.inc)。只读重挂后核对了 8 个路径，其中 7 个文件逐字节计算摘要。未改动的 BaseSystem 沿用原回执及文件属性，移交前由 Surface 上的 EFI 完整校验。

选 Z12，短按电源键确认，在下一次提示时按 M。进入恢复界面后，打开“磁盘工具”，选择“显示所有设备”，拍下设备列表。此版内盘只读。若停在文字界面，等顶部 SAMPLE 显示 0000000F 或更大，拍下顶部完整 17 行，包括 PATH、COPY、AES 和 SSD。下方白条不用等满。

[介质代码](tools/denali_26c91_media_identity.py)在驱动注册前发布厂商、产品和固态介质类型。每次采样只查三星设备下的 IOBlockStorageDriver 及其直属的整盘 IOMedia。不会按磁盘编号全局搜索。若十七行诊断仍显示，按下表核对最后一行的[预期读数](evidence/denali-26c91-media-objects.json)。

| 字段 | 十六进制 | 含义 |
| --- | --- | --- |
| SSD | 00000007 | 提供程序已启动，介质类型为固态，IOBlockStorageDriver 已附着 |
| WHOLE | 00000007 | 唯一整盘，容量为 2,000,409,264 个扇区，首选块长 512 字节 |
| BSD | 00000007 | 已发布设备名称和主、次设备号。屏幕仅显示是否存在 |
| ACCESS | 00000001 | 整盘只读。0 表示未知，2 表示可写 |

若 WHOLE 为 00000080，检测到了多个整盘，后续字段不作判定。即使四项都符合预期，仍需从恢复界面的“磁盘工具”中选择“显示所有设备”，确认 Samsung 是否列出。此版没有向内置盘发出写入、抹除或格式化命令的路径。

### 磁盘工具的写入准备

[写入接口](tools/denali_26c91_diskutility.py)的 [Z12 交叉编译记录](evidence/denali-26c91-diskutility-media-objects.json)沿用同一份三星设备标识和整盘观察代码。写入按最多 8 个 512 字节扇区分段，每段使用 FUA，缓存同步提交独立 NVMe Flush。两个系统镜像的读取路径保持原样，没有加入 NVMe Format 命令。该记录仅验证编译和对象间符号引用。当前 U 盘的内盘驱动仍只读。待恢复界面能看到三星整盘，再为磁盘工具准备可写启动版。

### Apple 安装盘的传输准备

[源盘映射](tools/denali_26c91_install_parts.py)只读 Apple 安装器已经完成的项目磁盘镜像。[分片清单](evidence/denali-26c91-install-parts.json)将主 APFS 的非零块分到 24 个文件，iSC 的非零块分到 1 个文件，每个文件最多 1 GiB。总计需传输 24,897,388,544 字节。与 Z15 写入后 U 盘可用的 28,389,130,240 字节相比，尚余约 3.25 GiB，未计文件系统开销。

`--record` 只读取项目清单。需要数据时，`read_part` 从源盘镜像按需读取，每 2 MiB 按原始分块清单核对后交付，无需在 Mac 再存一份大镜像。零范围保留在分区内的原位置，未来还原时必须初始化。当前没有写出这些文件、选择目标分区或向 Surface 写盘。是否使用这一路径要看恢复界面和官方安装器在实机上的结果。

### 图形启动前的时钟依赖

[Yoga 的网络注册顺序](https://github.com/sqlsec/Snapdragon-Hackintosh/blob/4ac64ecb6275aeca0fb3bb65794f5ee7889ba305/tools/stage1-kc/build-kc-x1e.sh#L575-L593)让 X1EEthernet 等待 IOBSD，再让 IOTimeSyncRootService 等待 X1EEthernet。[Z12 的静态清单](evidence/denali-26c91-z12-timesync.json)显示当前集合保留 Apple 原有匹配条件。IONetworkStack 等待 IOBSD，IOTimeSyncRootService 匹配 IOResources，IOTimeSyncClockManager 匹配后者创建的服务。没有发现类名含 Ethernet 的匹配条目。驱动也可通过代码直接注册，需在实机检查接口及时钟是否发布。

[检查工具](tools/denali_26c91_timesync.py)从 26C91 解析了 493 个网络符号，IOEthernetController 的 400 项和 IOEthernetInterface 的 346 项方法声明与板级接口一致。没有加入网络驱动或修改服务匹配条件。这项检查无法解释此前 PID 1 停在第 40 次 BSD 调用的原因。

## 已构建 · Z11 · 为恢复系统提供软件 AES 服务

[构建核对](evidence/denali-26c91-z11-build.json)单独记录内核与启动包。Z11 未单独写盘，功能已合入 Z12。

[驱动](tools/denali_26c91_accelerator.py)使用 UniXNU SoftwareAES 和现有的 macOS 板级注册代码。两份 Apple 卷通过认证后启动服务，调用 XNU 已注册的 corecrypto。使用 26C91 的 IOCryptoAcceleratorFamily 解析全部 10 个函数和 1 个数据符号，核对 285 个方法槽。将原有的板卡特定密钥派生代码排除在 Surface 构建之外。只处理显式传入的软件密钥，拒绝硬件密钥请求。设备树保留 defaults 节点，未改 AppleImage4 的处理函数、认证数据或等待条件。

在 Surface 上，AES、KAT、INTERFACE、REGISTER 四项都为 1 才表明驱动通过已知答案测试和接口自检并完成注册。再看 PID1 BSD、CALLS、REGION、SPAWN 和 FRAMES，确认启动是否越过第 40 次 BSD 调用。即使服务全部通过，也需要看到实际的恢复界面。若系统停在文字画面，拍到第 16 行。内置三星盘保持只读。

## 已更替 · Z10 · 查明 PID 1 在等待什么

[Z10](evidence/denali-26c91-z10-usb.json) 选唯一菜单项，短按电源键确认，再按 M。若进恢复界面，打开“磁盘工具”并选择“显示所有设备”，先确认 Samsung。若仍是文字，等顶部 SAMPLE 到 0000000F 或更大，拍到全部十五行，尤其是 PATH 和 COPY 两行。内盘保持只读。

[新增标记](tools/denali_26c91_route.py)沿用 Z09 的数值查询。PATH 仅显示 XNU 用已匹配的内核注册名拼出的前 70 个字符，转为大写。在追加数字参数前读取，不显示调用者传入的字符串或查询值。COPY 依次标记准备返回数据、准备复制、复制完成或复制报错，取值 1 至 4。MATCH 的最高字节 1 至 5 依次表示进入匹配、准备限时等待、准备不限时等待、匹配成功或未找到。低 16 位是固定类别表的序号。BLOCK 的最高字节 1 表示进入线程调度，2 表示已返回。进入时低字节为 XNU 的 block_hint，0 表示没有提示。BLOCKS 只统计本次处理函数内该线程调用调度器的次数。单看调度次数不能认定有死锁。

## 已实测 · Z09 · 第六次查询到达处理函数调用点，内盘独立读取通过

[IMG_0331](evidence/denali-26c91-z09-live.json) 拍在刷新途中。D3 校验通过，顶部已更新至第 10 秒，下方 SAMPLE 仍为第 6 秒。与 Z08 相同，CALLS 40 次，PID1 BSD 00CAFFFF。QUERIES 6 次，QUERY 08000000 已经过权限检查，尚未观察到处理函数返回。MIB 的前两级及末节点编号都是 100。XNU 从 100 起自动分配编号，不能据此确定节点名称或层数。只读探测改为读取首尾扇区，完成计数从 78 变为 17。

[Z09 介质记录](evidence/denali-26c91-z09-usb.json) 中只有一个手动启动项，内盘只读。

[查询标记](tools/denali_26c91_sysctl.py)只由 PID 1 的数字 sysctl 查询更新。QUERY 最高字节 01 表示进入，02 已准备请求，03 进入查找，04 和 05 分别匹配前两级，06 已找到节点，07 即将取得处理锁，08 即将调用处理函数，09 函数已返回，0A 用户查询已返回。MIB 的两个 16 位数是已匹配的两级内核编号。NODE 高 16 位是固定名称表中的序号（从 1 开始，0 表示未分类），低 16 位是注册编号。QUERIES 为调用次数。不读取查询值。原权限检查和返回值保持不变。

[三星盘识别](tools/denali_26c91_nvme_probe.py)保留控制器、容量、扇区大小和 DMA 检查，只验证首尾 LBA 可读。移除了对现有 GPT 摘要和 ESP 测试文件的依赖。I/O 计数会相应减少。

## 已实测 · Z08 · 采样到 PID 1 第 40 次 BSD 调用

[IMG_0330](evidence/denali-26c91-z08-live.json) 的 D3 与文字都给出 S240 和 INFO 5000000F。第 15 秒，SVC 52 次，CALLS 40 次，ROLES 1，FRAMES 0。PID1 BSD 00CAFFFF 指向 202 号 sysctl，未看到正常返回。LAST ERR 01E30001 对应之前的 483 号调用，REGION 0126000C 对应 294 号共享区查询。后两项尚不能证明根因。

[Z08](evidence/denali-26c91-z08-usb.json) 选唯一菜单项，短按电源键确认，再按 M。顶部文字出现约 30 秒后拍完整十二行，尽量拍到 SAMPLE 至少 0000001E。若进图形界面，打开“磁盘工具”并选择“显示所有设备”。内盘仍只读。

[定时观测](tools/denali_26c91_progress.py)最长持续约 90 秒。SAMPLE 是计划采样的相对秒数，所有数字均为十六进制。SVC 是所有用户进程的特权调用计数，OTHER EC 高字节为最近其他同步异常的类别，低 24 位是次数，正常缺页也会增加。PID1 BSD 和 LAST ERR 各自高 16 位为调用号，低 16 位为返回值。FFFF 可能表示尚未返回或内部重试。REGION 跟踪共享区域及映射调用。SPAWN 计成功创建次数，SP ERR 保留最近一次失败的 errno。采样按多线程汇总，单次调用或错误不能单独定位卡点。

返回的 U 盘若设备、上一份回执、文件大小和时间均匹配，准备阶段复用不变的镜像记录。变化时重新完整校验。写盘后仍回读启动文件和系统缓存，Surface 的 EFI 在移交内核前完整核对两份镜像的 SHA-256。

## 已实测 · Z07 · 首次观察到 PID 1 用户态调用

[IMG_0329](evidence/denali-26c91-z07-live.json) 显示 EXEC 20010000，CALLS 00000028，ROLES 1，FRAMES 0。`/sbin/launchd` 已正常装入，用户态至少发出 40 次 BSD 调用。计数可能包含 dyld 运行，未据此判断 launchd 主循环就绪。底部白条由 XNU 的 `vc_progressmeter_task` 按时间推进，内核阶段默认上限是 512/1024。无需等待进度条走满。

[Z07](evidence/denali-26c91-z07-usb.json) 沿用 Z06 的显示和输入配置。

[诊断](tools/denali_26c91_launch.py)中 EXEC 的最高位数字 1 表示尝试装入，2 表示调用返回，中间两位表示尝试序号，低 16 位是 errno。CALLS 是 PID 1 的 BSD 调用计数，按里程碑刷新。ROLES 按十六进制组合，01 为 PID 1，02 为其他用户进程，04 为磁盘仲裁，08 为 WindowServer，10 为 Recovery Springboard，20 为磁盘工具，40 为安装助理，80 为 loginwindow。后六项只比较内核中的进程短名。出现匹配不说明窗口已显示。FRAMES 计数开始后停止这些调用触发的绘制。

## 已实测 · Z06 · 屏幕服务启动，PID 1 装入调用返回

[IMG_0328](evidence/denali-26c91-z06-live.json) 对应 [Z06](evidence/denali-26c91-z06-usb.json)。顶部 D3 保留 S237，CRC 为 B6A4。独立映射的文字行已更新到 S240 INIT EXEC RETURNED，INFO 与 PID1 都是 5。STAGE A，DT START 00010001，PROBE 01010001，PM 04000000，SAM BUS 1。面板匹配和映射成功，注册一次。照片未显示桌面或图形恢复工具。

Z06 启用了 `offline-legacy-gop=1` 和 CPU 显示所需的电源管理、校验、传输与队列回收选项。显示服务启动后才尝试连接 [Type Cover](evidence/denali-26c91-cover.json)，触控板先作为普通指针使用。没有读取或记录按键内容的诊断项。

- STAGE A 且 DT START 00010001 表示显示服务启动成功。PROBE 前两个字节指示匹配和帧缓冲映射，后两字节是注册次数。PM 高字节是电源管理阶段。
- SAM BUS 取值 FFFFFFFE 表示尚未尝试，FFFFFFFF 表示失败，1 表示总线已启动，键盘和指针还需实际操作确认。
- PID1 值 1 到 5 依次表示进入初始化线程、准备虚拟内存、准备完成、调用加载程序、内核已从加载函数返回。最后一步仍需用独立证据确认用户态实际运行。

## 已实测 · Z05 · 两次认证、切换恢复卷与 BSD 初始化完成

[IMG_0327](evidence/denali-26c91-z05-live.json) 对应 [Z05](evidence/denali-26c91-z05-usb.json)。S237，INFO 0，MEDIA 001CFC61。FIRST 和 SECOND 分别指向 Root Volume 和 BaseSystem，BASE 为 1，APFS 报告恢复卷根哈希验证成功。两个 ROOTAUTH 均返回 0，根目录已切换，BSD 初始化已返回。GOP 与 SURFACE 均为 0，DT START 00010000，面板服务未启动。此版未传入驱动要求的 `offline-legacy-gop=1`。

[映像封装](probe/denali_ramfile.inc)把从原始 GPT 保留的前 20,480 字节、已校验的 1,847,590,912 字节 APFS 数据和后 16,896 字节按原顺序交给 XNU。它通过 [Apple DiskImages](probe/denali_image_controller.inc) 创建磁盘，按恢复卷 UUID 匹配设备，并继续执行原有的只读挂载及根认证。

S232 的 INFO 高四位 9、A、B、C、D 依次表示加载 Apple 驱动、查找 IOHDIXController、提交内存镜像、等待枚举、查找恢复卷。MEDIA 中 0x100000 代表找到控制器，0x80000 代表已提交镜像，0x40000 代表控制器返回成功且枚举已结束。只有出现后续 0x40、0x2000、0x4000 才分别表示已挂载恢复卷、通过认证和切换完成。

## 已实测 · Z04 · 后接入的恢复盘枚举完成，第二次挂载仍返回 EBUSY

[IMG_0326](evidence/denali-26c91-z04-live.json) 与 [Z04 启动盘](evidence/denali-26c91-z04-usb.json) 已核对。S249、INFO 00000010，MEDIA 00049C3B。主系统卷认证成功，第二个盘也已完成枚举。APFS 先报告缓存外部设备的容器信息，再报告根挂载资格检查失败。FIRST 00D3B932，SECOND FFFFFFFF，没有第二个卷的类型记录。GOP 尚未调用。

[恢复盘注册](tools/denali_26c91_late_media.py)移到主卷认证、devfs 就绪之后。MEDIA 的 0x40000 表示恢复盘子树已完成枚举，0x10000 和 0x20000 分别表示观察到 `vfs_is_basesystem` 返回真和假。两个标记可因不同调用同时出现，均不改变返回值。FIRST 和 SECOND 按是否进入第二次 VFS_MOUNT 分组，记录最近一次根哈希日志中已知的卷类型标签。00D3B932 是普通根卷，00D3B967 是 BaseSystem，FFFFFFFF 表示尚未观察到日志，0 表示标签不在已知列表内。

[显示驱动](evidence/denali-26c91-dual-panel.json)仅在切换成功后调用。S232 的 INFO 高四位为 6、7、8 时分别表示加载图形服务、开始注册面板、调用已返回。GOP、SURFACE 是服务加载状态。STAGE 为 0000000A 且 DT START 为 00010001 表示显示服务已启动，仍需单独确认 WindowServer 和实际界面。

## 已实测 · Z03 · 系统快照挂载及认证通过，恢复容器被拒绝

[IMG_0325](evidence/denali-26c91-z03-live.json) 的 D3 校验通过，S249，INFO 为 00000010。手工读取的 14 条 LOG 已与 [Z03](evidence/denali-26c91-z03-usb.json) 内核逐条核对。APFS 报告根哈希验证成功并已挂载只读系统卷，MEDIA 9C3B 中的 0x8000 表明系统卷 ROOTAUTH 返回 0。第二次挂载收到 `check_rootmount_qualification() returned false` 和 `EBUSY`。尚未调用恢复卷认证。LBA MISS 为 FFFFFFFF，未观察到缓存缺页。

[只读缓存](tools/denali_26c91_bootstrap.py)包含安装镜像中的两份 GPT、iSC、主 APFS 前 2 GiB 的有效区段以及独立恢复分区的部分区段。只把已证实全零的区段当作零，缺页时返回 I/O 错误并保留首次缺失的镜像 LBA。LBA MISS 为 FFFFFFFF 表示还没有观察到缺失。缓存不能用作安装源。完整安装镜像另存于本地。

[挂载流程](tools/denali_26c91_two_stage.py)用 System 卷 UUID 匹配设备，用卷组 UUID 作为 boot-uuid，使用安装器所建的快照名称。S228 和 S229 指第一阶段。S232 的 INFO 高位依次为 0 主卷认证结果、1 匹配恢复设备、2 挂载、3 认证、4 切换根目录、5 完成切换。只有两个卷分别通过 Apple 对应的根卷认证后，才允许继续初始化 PID 1。显示驱动尚未启用。

## 已实测 · Z02 · 从临时设备目录挂载恢复卷

[IMG_0324](evidence/denali-26c91-z02-live.json) 顶部数据与 CRC16 一致。MEDIA FBB 证明已建立临时 devfs 并从内核挂载路径进入 APFS，仍为 BASE 0、DEFAULT 2、NAMED 2，S228 停止。

[启动流程](probe/denali_recovery_namespace.inc)将临时 devfs 挂在内存中，只在该实例下建立 `/System/Volumes/BaseSystem`。核对设备号后，使用 [XNU 的 kernel_mount](tools/denali_26c91_namespace.py) 打开设备与挂载 APFS。MEDIA 的 0x100、0x200、0x400、0x800 依次表示 devfs 挂好、临时目录生效、块设备一致、即将进入 APFS。S229 仅说明挂载返回，随后还须根卷认证、PID 1 与图形会话。内盘保留只读限制。

U 盘清理以同一次连接的设备身份和恢复镜像校验为前提。新菜单和文件在只读重挂后通过校验，再清掉 547 个历史文件及其附属文件，最终复核 7 个启动文件，剩余 28,752,510,976 字节。清单只包含项目文件。

## 已实测 · Z01 · 恢复卷挂载期间暂缓注册根设备

[IMG_0323](evidence/denali-26c91-z01-live.json) 的 12 字节数据和 CRC16 校验通过。右侧只拍到 3 个绿色标记，完整相位记为未知。S228，MEDIA BB，BASE 0，DEFAULT 2，NAMED 2，FLAGS 04101001。仍在查找根快照时停止。

[Z01](tools/denali_26c91_pending.py) 将待挂载设备单独保存，成功后才设置 rootdev 和 rootvp。MEDIA 高位 0x80 表示进入该路径，0x40 记录挂载成功分支。保留 Apple 根卷认证与只读限制。

## 已实测 · Z00 · 核对恢复卷类型与挂载点

[IMG_0322](evidence/denali-26c91-z00-live.json) 顶部数据行 CRC16 校验通过。S228，MEDIA 3B，BASE 0，DEFAULT 2，NAMED 2，FLAGS 04101001。APFS 仍按主系统导入哈希并查找快照，恢复卷没有快照。更改挂载点没有解除阻塞。

[Z00](tools/denali_26c91_pivot.py) 在调用文件系统期间使用 XNU 的 `/System/Volumes/BaseSystem` 挂载点名称和挂载中标志，成功后再发布为根。BASE 来自 APFS 导入根哈希时的类型参数，DEFAULT 和 NAMED 记录两次快照查找日志中的错误号，FLAGS 是进入文件系统前的 VFS 挂载标志。尚未取得的值显示为 FFFFFFFF。数值来自三条已按文件集核对的日志格式，不读取字符串参数的内容。

## 已实测 · Y99 · 只读挂载恢复卷

[IMG_0321](evidence/denali-26c91-y99-live.json) 对应 [Y99](evidence/denali-26c91-y99-usb.json)。S228，INFO 01000003，MEDIA 3B，SEEN ED，FOUND 89，COUNT 1A。可见日志新增外置媒体容器和 sysctl 注册项，未显示 Y98 的 APFS mountroot 日志。最后三项仍然是快照查找失败，panic 位置相同。未到达挂载返回点。

[Y99](tools/denali_26c91_base_mount.py) 从已打开的块设备调用 `VFS_MOUNT`，使用 XNU 的 BaseSystem 内核挂载参数。只对已匹配的恢复卷使用这条路径。成功后 MEDIA 增加 `0x40`，核对设备和只读标志，将挂载点设为根。S229 对应挂载返回成功，S232 的 INFO 是 `FSIOC_KERNEL_ROOTAUTH` 在 BaseSystem 模式下的返回值，非零立即停止。S249 保留挂载错误。进入用户空间和看到磁盘工具仍须分别实测。

## 已实测 · Y98 · BaseSystem 标记生效，仍查找根快照

[IMG_0320](evidence/denali-26c91-y98-live.json) 对应 [Y98](evidence/denali-26c91-y98-usb.json)。S228，INFO 01000006，MEDIA 3B，SEEN ED，FOUND 89。与 Y97 相比，挂载标志位 0x20 已置位，APFS 的 14 条格式偏移和 panic 保持一致。最后三条分别指向根快照名、默认快照 XID 和具名快照查找失败。

[本次构建](tools/denali_26c91_basesystem.py)沿用 Y96 的匹配路径。原始 BaseSystem 无快照。XNU 的常规二次挂载会在 `vfs_syscalls.c` 标记 `MNTK_SUPL_BASESYSTEM`。此处只在首次只读挂载已匹配的 APFS 恢复盘时传递该标记，MEDIA 新增位 `0x20`。设备树中的两个认证键都引用相同的原始 Apple BaseSystem 记录，EFI 重新计算设备树和镜像边界。其余根验证仍须完成。

## 已实测 · Y97 · 认证属性可见，缺少根快照

[IMG_0319](evidence/denali-26c91-y97-live.json) 对应 [Y97](evidence/denali-26c91-y97-usb.json)。S228，INFO 01000004，MEDIA 1B，SEEN ED，FOUND 89。与 Y96 相比多查到 `system-volume-auth-blob`。记录出现 ARV 启用及导入根哈希的日志，未再看到空载荷错误。新的 `047A52FC / 00D3CC85` 指向根快照查找失败。没有证据显示根卷已挂载或完成认证。

## 已实测 · Y96 · IOKit 恢复卷进入 S228

[IMG_0318](evidence/denali-26c91-y96-live.json) 对应 [Y96](evidence/denali-26c91-y96-usb.json)。D3 校验通过，S228，INFO 01000005，IO 4E，IRQ F7。MEDIA 1B 表示找到内存、读了盘头、容器开头和其他 APFS 扇区。前一次的 md0 设备号 03000000 已改变。

[Y96 构建](tools/denali_26c91_base.py)沿用 Yoga 的 IOMedia 匹配方式。Apple BaseSystem 只有一个 System 卷，无卷组、Preboot 和快照。EFI 仍逐字节验证 APFS 镜像，改用 DenaliBase 描述这段内存。通过[只读磁盘](probe/denali_base_disk.inc)发布原始保护 MBR、主备 GPT 和 APFS。恢复后的 1,847,628,288 字节与 Apple 原始镜像摘要一致。镜像在内存中，未向内盘写入分区表。MEDIA 各位依次表示找到内存、读前部、读尾部、读容器开头和读容器其他位置，位值为 01、02、04、08、10。

APFS 日志首条可见的 `00D2802A` 对应根哈希与清单提取失败，`00D3F91B` 记录 mountroot 调用，随后可见 APFS 检查点搜索。仍在 `047A5258 / 00D3CC0C` 因空载荷停止。确认了根设备匹配，尚无 S229 或恢复界面。面板只记录格式位置，无法还原错误参数。

### Y97 与 Y96 的区别

Y96 的 26C91 文件集中，APFS 的 `__TEXT` 段在 `0x00D29E59` 和 `0x00D29E74` 分别包含 `apfs_extract_root_hash_arm` 和 `/chosen/secure-boot-hashes`。这给出了 ARM 端的节点线索，实际读取与校验结果仍需看实机。

[制备脚本](tools/denali_26c91_base.py)将 Y96 的 208 字节 `system-volume-auth-blob` 原样移到该子节点。[写盘前核对](tools/denali_26c91_recovery_update.py)比对内核、信任缓存、启动参数及解码后的整棵设备树。没有自造快照、改写 Apple 镜像或更改 APFS 校验。

## 已实测 · Y95 · S228 APFS 挂载日志

[IMG_0317](evidence/denali-26c91-y95-live.json) 显示 APFS SEEN FC、FOUND 88、COUNT 11（均为十六进制）。[记录器](tools/denali_26c91_mount.py)只统计指定接口查询和静态日志格式的位置。记录中未见对两个卷认证属性的查询，未覆盖所有设备树访问路径。末 14 条消息的格式位置均落在 [Y95](evidence/denali-26c91-y95-usb.json) 对应 APFS 驱动内。可见 RAMDisk 启动、检查点搜索、获取默认快照失败、载荷指针为空，最后仍为 S228。

## 已实测 · Y94 · S228 重复出现

[IMG_0315 和 IMG_0316](evidence/denali-26c91-y94-live.json) 显示相同的 APFS 调用点和格式。全屏色块为 `d380004e 03000000 ffe4556c`，IO 为 78，IRQ 为 228。已核实 U 盘设备树中有认证数据。

[U 盘回读](evidence/denali-26c91-y94-usb.json)覆盖 209 条路径和 11 个摘要。手选第 1 项 Y94，按电源键确认，再按 M。若停住两分钟，拍下全屏包括顶部 INFO 和第二行。若进入恢复界面，请打开「磁盘工具 → 显示 → 显示所有设备」，保留现有分区。S229 只代表根挂载函数返回成功。

[Y94 的启动程序](tools/denali_26c91_recovery_boot.py)沿用 Y93 的内核和信任缓存，只更新启动程序、设备树和菜单。读取 26C91 清单中 BaseSystemVolume 对应的 IM4P，核对 SHA-384，向 /chosen 提供完整 208 字节的 csys 载荷，声明 recoveryos。只在 md0 同时承担根卷和 BaseSystem 时使用同一份记录。已安装的系统卷需使用自身的认证数据。

## 已实测 · Y93 · S228 MOUNT BASESYSTEM

[IMG_0313 和 IMG_0314](evidence/denali-26c91-y93-live.json) 显示 S228，IO 68，IRQ 226。全屏原图上排色块解出 `d3800044 03000000 ffe4c1ad`，CRC16 为 c1ad。此时 setconf 已返回，INFO 为 rootdev。CALL 047A5258 对应的调用点和 FORMAT 00D3CC0C 均在 APFS 驱动内，报错为全局载荷指针为空。未观察到根卷挂载成功。

[Y93 回读记录](evidence/denali-26c91-y93-usb.json)确认本次启动所用的内核集合、设备树、引导程序和菜单。

[构建脚本](tools/denali_26c91_recovery_trace.py)在菜单和 EFI 中固定 `dtrace_kernel_symbol_mode=0`，即 XNU 的 `DTRACE_KERNEL_SYMBOLS_NEVER`。在该模式下，SDT 和 FBT 的限制检查会提前拒绝探针，沿用原有的设备初始化顺序。正常的异常处理和内盘只读策略保持不变。若 XNU 在异常报告时有有效的 64 位保存状态，FAULT 行显示当前内核集合内的 PC、LR 偏移及 ESR。否则仍保留通用 PANIC 报告点。两种输出中偏移超界均显示 FFFFFFFF。

## 已实测 · Y92 · S226 INIT SDT

[IMG_0311 和 IMG_0312](evidence/denali-26c91-y92-live.json) 显示 S226 INIT SDT。全屏图解码为 `d3800044 0000001a ffe2aedd`，CRC16 为 aedd，IO 为 68，IRQ 为 120。INFO 1A 对应进入 sdt_init 之前的标记。CALL 052A9604 减去返回步长与文本重排量后落在 `panic_with_thread_kernel_state`，FORMAT 0022FD18 对应通用异常报告。[核对代码](tools/denali_26c91_y92_live.py)未取得实际故障指令。以下保留当时的操作。

[U 盘已回读](evidence/denali-26c91-y92-usb.json)。更新前逐字节读取并校验共享恢复卷，更新后只读重挂，检查 199 条路径及 11 个摘要。手选 Y92，电源键确认，再按 M。保持连接，进度停止两分钟后拍整屏，尤其是顶部右侧 INFO 和可能出现的第二行 PANIC。若进入图形界面，请打开磁盘工具并显示所有设备，保留现有分区。

[S226 的 INFO](tools/denali_26c91_bsd.py) 使用十六进制。01 是控制台，02 进入伪设备循环，10–1D 标明当前设备，20 发布 IOBSD，21 表示已返回，22 表示整个 bsd_autoconf 返回。30–40 覆盖 DTrace、网络和系统时间，41 表示时间初始化返回。PANIC 行记录调用返回点和格式串在当前内核集合中的偏移，超界显示 FFFFFFFF。结合这一版的映射判断，不记录参数内容。

## 已实测 · Y91 · S226 BSD AUTOCONFIG

[IMG_0309 与 IMG_0310](evidence/denali-26c91-y91-live.json) 显示恢复镜像读完且通过 EFI 校验，`rd=md0`。全屏照[解码](tools/denali_26c91_recovery_photo.py)为 `d3800044 00000000 ffe2325b`，CRC16 为 325b。屏幕显示 IO 00000044、IRQ 00000043、INFO 00000000，即记录该阶段时有 68 条已完成命令、67 次计时器中断。内盘 16 页原始数据在后续启动中匹配。S226 标在 bsd_autoconf 调用之前，到 S227 之间还有其他初始化工作，不能据此判断具体挂点。以下为当时的操作。

[恢复卷核验](evidence/denali-26c91-recovery.json)涵盖 GPT、APFS 范围、与清单对应的目录树根、8,995 个元数据节点、10 个抽样文件和原始信任缓存。安装助理、恢复界面、磁盘工具均在抽样范围内。[U 盘回读](evidence/denali-26c91-recovery-usb.json)核对了 194 条路径和 21 个完整摘要，包括整个 Y91BASE.BIN。已移除废弃分片。默认项仍为 CPU 信息，无倒计时。该记录截至弹出 U 盘，实机结果另记。

1. Surface 从 U 盘启动，手选第 1 项 `Y91 - macOS 27.3.1 Recovery - internal NVMe read only`。按电源键确认，看到 `Press M` 后在 30 秒内按 M。
2. [EFI](probe/denali_recovery_load.h) 逐段读取到内存，正常应显示 `1762 / 1762 MiB` 和 `BaseSystem verified`。进度变化期间保持供电和 U 盘连接。
3. 若进入恢复界面，打开「磁盘工具 → 显示 → 显示所有设备」，拍下左侧设备树及内盘容量。本轮[内盘驱动](probe/DenaliRecoveryDisk.cpp)只读，保留原分区，不执行抹掉、急救或安装。
4. 若停住两分钟，拍整屏，保留菜单标题、顶部两行色块、S 编号、IO、IRQ、INFO 及可能出现的 STOP。若仍在加载，以进度为准。

[适配内核](tools/denali_26c91_recovery_kernel.py)使用开发版单核 XNU。引导参数为 `rd=md0 -v` 加板级参数，根卷来自内存，内盘只作独立设备。S199 表示进入 GIC 前的内盘检查失败，S200 表示已通过测试文件读回。S204–216 观察 GIC、CPU 和中断，S217–226 观察 BSD、IOStorageFamily、APFS 和三星设备注册，S227–228 寻找并尝试挂载根卷。S229 起观察挂载返回、根认证与 vnode，S233–238 观察 PID 1 创建及 BSD 初始化。S244–249 的错误和 INFO 优先保留。任一阶段编号单独出现均不能证明恢复界面已显示。

## 进行中 · 按 Yoga 的方法制作 26C91 系统盘

[Yoga 教程第 4.2 节](https://github.com/sqlsec/Snapdragon-Hackintosh/blob/4ac64ecb6275aeca0fb3bb65794f5ee7889ba305/docs/zh-CN/install.md#42-系统盘在-apple-silicon-mac-上制作)使用 Tart 调用 Apple 安装器。这里直接调用同一 [Virtualization.framework 接口](https://developer.apple.com/documentation/virtualization/vzmacosinstaller)，只为制作安装介质。Mac 不做登录或启动验证，实机验收仍在 Surface 完成。Yoga 使用 26C60，本机目标为 27.3.1（26C91）。

1. [恢复包工具](tools/denali_26c91_ipsw.py)从 Apple CDN 获取完整 UniversalMac IPSW，检查 25,731,481,818 字节、[整包 SHA-256 参考值](https://api.ipsw.me/v4/ipsw/Mac17,11/26C91) 和已固定的 Apple BuildManifest。中断后按本地分块记录重新核实已下载前缀。
2. [Apple 安装器程序](tools/denali_26c91_apple.m)在新的私有目录里只接入一个标称 100 GB 的空白文件，不接入主机或 Surface 物理盘。完成标志仅表示 Apple 安装回调成功并刷盘。安装期间和临时文件都占用主机空间。
3. 复核主备 GPT、分区范围、iSC、主 APFS、Recovery 以及成对的 System 和 Data。Yoga 的目标布局中主 APFS 后紧邻 iSC，iSC 的 500 MiB 内容之外另留 1 MiB 给日志。本机地址需要单独计算。卷标识、辅助存储和机器标识只留在私有目录。
4. SSD10 原始分片已从 U 盘移除，菜单制作入口已撤下。保留 SSD09 作为最后一次经 Surface 验证的诊断。不要重复写测试文件，不将诊断成功当成清盘条件。

在 Surface 上先进入安装环境再从磁盘工具清盘与直接迁移已安装卷组是两种不同的操作。制备系统盘不会触发任何一种清盘操作。未看到安装界面时，保留 Surface 原分区。

## 已通过 · SSD09 · 27.3.1 原生 NVMe 测试文件读写

[IMG_0308](evidence/denali-ssd-r91-live.json) 菜单为 SSD09，左上角 S198，两排色块解码为 `d31f005a af746724 ffc61864`。CRC16 为 `1864`。五项标志全齐，共完成 90 条命令。试写和恢复各 4 KiB，最终 16 页全部匹配。控制器已停，根桥命令已还原。此项无需再跑。以下保留当次步骤。

[介质回验记录](evidence/denali-ssd-r91-usb.json)覆盖 188 条路径。重新读取并核对活动项、回退文件和备份共 15 项的 SHA-256。173 条旧路径沿用上一版摘要。默认项仍为只读 CPU 信息，不自动开始读写。

1. 手选 SSD09，按电源键确认，出现 `XNU ENTRY` 后 30 秒内按 M。若出现 EFI 的 STOP，保留完整报错。停止前不拔盘、不关机。
2. 等到 S198 或 S199。其余编号若无变化，至少等两分钟。横拍菜单标题、左上 S 编号和两排色块，保留最右边缘。停驻后长按电源关机。
3. S198 要求完成 64 KiB 原始内容核对，第一页写入不同图案、刷新并读回，恢复、刷新，再次读取完整文件，并停机及恢复桥命令。S199 需[解码](tools/denali_26c91_native_photo.py)后判断，可能已经写入，不能推断文件已恢复。故障时不自动重试，不向后续数据区写入。

EFI 先核对 IORT 路由及五页内核缓冲区的临时双向映射，退出前解除。XNU 核对入口、链路、转换和控制器后重建私有轮询队列。不修改 SMMU 配置。唯一写地址在 NS1 的 LBA 0x80080 至 0x80087，位于现有 `DNA4C75E.BIN` 内。终端测试不挂载 APFS，不安装系统。

## 已观察 · SSD08 · 27.3.1（26C91）首核入口

[IMG_0307](evidence/denali-ssd-a91-live.json) 的左上方两格为橙、绿，菜单标题为 SSD08。S159 数据包 `d30c1133 00460001 ff9fd76b` 校验通过。控制器就绪，无致命错误，退出固件后 PCI 根端口命令低三位为 3，端点为 6。此项已完成，无需重跑。

[已更新手动菜单并核对 183 项](evidence/denali-ssd-a91-usb.json)。保留 SSD07 的菜单备份和原有程序。系统索引服务暂时占用 U 盘，原连接上重新核对新增文件和菜单后完成普通卸载、只读回验及弹出。

1. 手选第 1 项 **SSD08 - macOS 27.3.1 - XNU entry and NVMe**。电源键确认。看到 `XNU ENTRY` 后 30 秒内按 M。无需重复 SSD07a。
2. 拍横向全屏，含左上两个小方块、S 编号、两排色块最右端及菜单标题。橙块表示准备退出固件，绿块表示已退出。若只到 `ARMED`，也保留同一范围。停驻后长按电源关机。
3. 首核汇编、末段页表和 C 入口统一使用文件集长度 `0x8814000`、内核数据上界偏移 `0x8888000`、预留长度 `0xe888000`。此项仍只观察寄存器，不提交 NVMe 命令。

## 已观察 · SSD07

[IMG_0305](evidence/denali-ssd-c91-live.json) 显示 `SSD07a PASS`。NVMe PassThru 读取 16 × 4 KiB 全部匹配。NSZE 和 NCAP 均为 `773BD2B0`，格式号 0，FLBAS 为 `10`，MS 为 0，DS 为 9。SSD06 的旧条件会把元数据位置位当作错误，即使本格式无元数据。固件路径已经验证，无需重跑。

IMG_0306 显示 `SSD07 26C91 XNU REGISTERS` 与 `XNU ENTRY ARMED`。照片没有 S 编号，无法据此确认已经退出固件。镜像大小变动使 EFI 传入的参数地址比首核汇编要求的高 64 KiB。该旧检查如果执行，会在首核入口停驻。C 层也有独立的旧边界，必须一起更新。

[已核对 178 项并正常弹出](evidence/denali-ssd-c91-usb.json)。同一次插盘按顺序执行下面两项。若固件读盘程序已返回菜单，可以继续运行独立的 XNU 项。

1. 选 **SSD07a**，电源键确认。保留 NSZE、NCAP、NSFEAT、NLBAF、FLBAS、DPS、IDX、MS、DS 和末行。约 25 秒回菜单。新程序解析完整的 LBA 格式序号，单独判断可分配容量和地址范围。仍要求同一盘、同一文件区间、512 B 扇区且无元数据和保护信息。
2. 选 **SSD07b**，电源键确认。出现 `XNU ENTRY` 后 30 秒内按 M。拍摄完整的菜单标题、S 编号、顶部两行色块和最右边缘。若在 EFI 中退回，保留报错画面。XNU 停驻后长按电源关机。
3. 26C91 的内核集合与信任缓存按新版本打包。启动入口偏移 `0x4ba0488`，首核页表偏移 `0xddb000`，启动前核对 89 个函数。S159 表示 XNU 能观察到控制器。此项未加载系统卷，未接管 NVMe 队列，也未安装系统。

## 已观察 · SSD06

[IMG_0304](evidence/denali-ssd-nvm-live.json) 显示 `STOP 11 SC 0000 NS1 GEOMETRY`。EFI 设备路径、主备 GPT、FAT 文件及 128 个扇区都符合预期。IORT 把请求者 0100 映射至 15400000 上的 SMMUv3，SID 00060100。传输页的两种临时映射均在 4 GiB 以下，已解除。PassThru 标志为 000F，对齐 8。两条 Identify 命令完成，旧程序未显示哪个参数导致停下。后续 16 条 Read 未发出。本次记录不能证明交接后有可用的 DMA 地址。

[已回验 172 项并弹出](evidence/denali-ssd-nvm-usb.json)。手选第 1 项 **SSD06 - NVMe Identify and read 64 KiB**，按电源键确认即可。保留 IORT、SID、Transfer page、PassThru、控制器与命名空间信息及末行。程序会在 60 秒后回到菜单。

## 已观察 · SSD05

[IMG_0303](evidence/denali-ssd-dma-live.json) 显示 `NVM MODE`，在提交 Identify 前停止。原判断只接受物理标志单独置位，而 EDK2 允许同时报告物理和逻辑访问。SSD06 先显示标志及对齐值，仍要求物理能力并重新核对同一三星设备。

[已回验 170 项并弹出](evidence/denali-ssd-dma-usb.json)。手选第 1 项 **SSD05 - PCI DMA and NVMe read - UEFI**，按电源键确认。此项在 UEFI 运行，不用按 M。拍全页，包括 IORT、PCI CMD、CAP、公共缓冲映射、PassThru、标识和最后状态。60 秒后返回菜单。

程序重新核对三星设备、主备 GPT、FAT 链和 128 个扇区，读取 PCIe 与 NVMe 状态，用 EFI 的 PCI I/O 协议观察 64 KiB 公共缓冲区，再解除映射并释放。由同一控制器的固件 PassThru 接口读取控制器与命名空间标识，最后直接读回 16 页测试数据。映射关系只适用于本次固件会话。全程无媒体写入。

## 已完成 · SSD04

[IMG_0302](evidence/denali-ssd-xnu-live.json) 已确认 S159，后续不用重跑。

[已回验并弹出](evidence/denali-ssd-xnu-usb.json)的 SanDisk 上有 168 项。该菜单仅保留读操作，SSD02 已移出菜单。内盘文件验证已完成，不需要再建文件。

1. 从 U 盘启动，手选第 1 项 **SSD04 - XNU NVMe registers - read only**。默认 CPU features 不会自动进入 XNU。
2. 按屏幕提示用电源键确认。见 `XNU ENTRY` 后 30 秒内按 **M**。若在固件页停下，保留完整错误文字。
3. 停驻后拍一张横向清晰照片，保留菜单标题、左上 S 编号、从左至右两排完整色块及最右边缘。再长按电源关机。
4. S151–159 表示逐步观察，S160–175 为停止原因。即使到 S159 也只确认寄存器可读。本版没有提交 NVMe 命令、写入媒体或安装系统。

## 已完成 · SSD02、SSD03 和 S146

见[文件和 FAT 回读](evidence/denali-ssd-file-live.json)及[单核映射](evidence/denali-match-map-live.json)。下列步骤对应历史菜单。

[本版回执](evidence/denali-ssd-file-usb.json) 已确认 156 → 163 项并弹出。测试目标只有这台 Denali 上的三星 1 TB。机主允许实写与达标后的清盘安装。本版只在内置 EFI 分区根目录新建 `DNA4C75E.BIN`。原启动目录、系统分区和启动变量保持原样。测试项逐项手选，无倒计时。

1. 从测试 U 盘启动。手选 **SSD02**，看到文件名后按屏幕提示确认。程序核定 PCI 地址、NS1、容量、主备 GPT、表 CRC `af746724` 和 ESP 的设备路径。它先检查文件不存在，再新建、写入 16 页、刷新文件及设备、关闭并重读 65,536 字节及 EOF。拍全页。遇到 STOP 时保留原状，不要重试写入或删除文件。
2. 见到 **SSD02 NEW + FLUSH + REOPEN PASS** 后，等返回菜单，完全关机。重新从 U 盘启动，选 **SSD03**。拍全页，尤其是 MCFG、BAR0、首 LBA 和末行。文件匹配与额外的 FAT 区间核验分别报告。若已经写过，同一版本后续只选 SSD03。两次检查由固件完成。
3. 返回菜单后，第 4 项 **Denali XNU CPU map** 是独立实验。确认退出 UEFI 后，出现 `XNU ENTRY: M within 30s` 才按 M。保留标题、S 编号和顶部双行色带，尤其最右端。停驻后长按电源关机。
4. S141、S142 对应根注册和平台匹配函数返回。S143、S144 分别是 ArmCpu 进入和 PIDR2 读取前。S145 表示版本不符，S146 表示映射返回成功，S147 表示参数或映射失败。S149 为启动线程完成 VM 限制，S148 为该线程准备等待，S150 表示等待失败或意外唤醒。两个线程的标记可能交错，单凭编号大小不能排序。

固件文件测试不启动 XNU。CPU map 不初始化中断分发器，也不接管 NVMe。清盘安装和启动系统需后续独立步骤。

## 过往现场记录

## 已观察到的结果

机主提供的 [P2 屏幕记录](evidence/p2-denali-screen.json) 显示 `P2 OBSERVED`、`P2 MSE/BME=1111 BAR=64 PF=0`、`DENALI-P2 DONE`。可定位的 PCI I/O 句柄中，根端口和三星 NVMe 身份检查通过，二者的内存解码与总线主控均开启。端点 BAR0 为 64 位、不可预取。发现阶段会跳过定位失败的句柄，未证明枚举完整。

本次为 `pci_visible.py` 生成的约 15 秒停留版，不是标准压缩包。`DONE` 在停留和返回之前打印。机主已确认随后回到 UEFI，手动调整 USB 启动顺序后进入 NixOS。无需重跑。

[DenaliShadow 尾部对照版](evidence/denali-shadow-field-tail-compare.json) 已在实机报告 `projection accepted; no EBS`，投影窗口 6 GiB，含 1,548,280 个尾部页。`Aborted` 是刻意保留固件的返回状态。机主另行确认等待结束后回到 UniXNU 菜单，随后强制关机才回到 NixOS；这不证明存在正常退出菜单的路径。旧严格版的 [stage=112 拒绝](evidence/denali-shadow-field-tail-counts.json) 仍保留。两者都未退出启动服务或运行 XNU。

## 已完成 · SSD01 和 S140

[IMG_0296](evidence/denali-ssd-gpt-live.json) 为 `SSD01 READ PASS`，三星 NS1 的表 CRC32 为 `af746724`。[IMG_0297](evidence/denali-root-loop-live.json) 在 root loop 项显示 S140，顶行为 `d2bb0201 00000000 ff8c4461`。工作循环已创建，在根设备注册前停驻。下面保留当时的菜单说明，无需重复。

[部署回执](evidence/denali-ssd-gpt-usb.json)已确认原 150 项、菜单备份和只读重挂后的 156 项。保留全部 149 个旧非菜单文件，正常弹出。

1. 关机插入测试 SanDisk，按住音量减并点电源，启动画面出现后松开音量减。默认项是 CPU features，没有倒计时。
2. 手选 **Denali SSD GPT - read only** 并确认。无需按 M。看到 `DENALI SSD 01` 后在 60 秒内拍下整页，保留表 CRC、最后一行 `SSD01 READ PASS` 或 `SSD01 STOP` 和错误码。
3. `READ PASS` 表示本次固件两次读到相同的 67 个扇区，包含保护 MBR、主备 GPT 头与条目数组。界面上的 `reads (hex) 0A` 是 10 笔读取。即使显示 `Media RO flag = 0`，也没有写过内盘。遇到 STOP 先按画面判读，不修改分区。
4. 若返回菜单，第二项 **Denali XNU root loop - terminal test** 是另一项独立实验。手选并按屏幕确认，见到 `XNU ENTRY: M within 30s` 才短按一次 M。拍下完整标题、左上 S 编号和两排色带。该项会停驻，结束后手动关机。S138 在根设备的工作循环工厂调用前，S139 表示返回空，S140 表示返回非空。三者都不能证明内盘已经由 XNU 管理。

SSD01 不会修改 BIOS 设置、控制器配置或内盘。XNU 项另用原有单核配置。不要把两项的照片合并成一次 XNU 读盘记录。

## 已观察 · Denali GIC ID

[IMG_0294](evidence/denali-gic-id-live.json) 已核对三绿、绿色长条、互补色带及 `b9e9`。版本字 `0x30`，CTLR `0xd0`，TYPER `0x016b001f`。下面保留该版现场说明，当前无需复跑。

[部署回执](evidence/denali-gic-id-usb.json) · [现场构建](evidence/denali-gic-id-candidate.json) · [30 次无盘对照](evidence/denali-gic-id-tcg.json)。这版只运行独立的单核诊断页，退出 UEFI 后读三次分发器寄存器并停驻。不会出现 XNU 的 S 编号。保留现有内盘、UEFI 启动项和 Secure Boot 设置。

1. Surface 关机后插入测试 SanDisk。按住音量减，点一下电源，出现启动画面后松开音量减。
2. 手选 **Denali GIC ID - read-only terminal test** 并按屏幕提示确认。默认项是只读 CPU features，没有倒计时。见到 `MARKER LIVE: M within 30s` 才短按一次 **M**。标题不同或被拒绝就拍下提示并停止。
3. 画面稳定后拍一张清晰的整屏原图，保留菜单标题、左上黑白棋盘格、最左侧状态块以及两排色带的左右两端。任何颜色或缺格都按所见拍照。停驻后长按电源关机，把盘接回 Mac。无需重复运行。

左侧三格依次代表版本、控制、容量。橙色表示读前标记，绿色表示读后的绘制完成。其下的长条全绿、左右定位色块完整且两排互补、CRC 一致时才解码。红条代表当前 EL 数据中止，品红条代表其他异常或内部检查失败。单凭橙格无法定位故障指令。读取使用 `python3 -B tools/denali_gic_id_photo.py 原图路径`，标题单独核查。另用 `python3 -B tools/denali_gic_id_receipt.py` 在 Mac 离线复核介质记录。

原有 146 项在两次挂载中核验，保留 145 个非菜单文件。Mac 和盘上的 `EFI/UniXNU/unixnu.before-gic-id.toml` 各存一份旧菜单。最后切换菜单，写后和只读重挂均验 150 项。仅更新指定移动盘。

## 已观察 · 单核 XNU pre-match（实机 S137）

**[IMG_0292](evidence/denali-prematch-live.json) 已确认到达本版预定终点，无需重跑。** 左上角为 S137，顶行 `d2bb0201 00000000 ff89bb94`，下排八白、两枚新增绿格、原十枚绿格和八青均可读，最右端四枚标签为绿。第二行在本版已有十二个连续绿色窄格。S137 表示开始通用匹配前的主动停驻。

### 此版操作及画面判读记录

[本次 USB 回执](evidence/denali-prematch-usb.json) · [现场构建](evidence/denali-prematch-candidate.json) · [无盘对照](evidence/denali-prematch-tcg.json) · [显示对照](evidence/denali-prematch-wide-tcg.json)。仅手选 **pre-match**。保留局部文本映射修正和 `window-auto=0`。本轮把停止点移到 `StartIOKitMatching` 调用之前，目标是确认能否从 S049 继续到 S136 和 S137。

1. Surface 关机后插入测试 SanDisk。按住音量减，按一下电源，出现启动画面后松开音量减。手选 **Denali XNU pre-match - terminal test**，按屏幕提示确认。默认项是只读 CPU features，没有倒计时。
2. 看到 `XNU ENTRY: M within 30s` 后，在 30 秒内短按一次 **M**。标题不同或出现拒绝、退回菜单时，拍下提示并停止。保留现有启动设置。
3. 画面稳定后拍一张未裁剪的全屏原图，包括菜单标题、左上角字模、顶部两排色块和最右边的标签。任一停点都有用。停驻时拍完长按电源关机，再把盘接回 Mac。无需重复启动。

| 现场字模 | 到达该位置代表的进度 |
| --- | --- |
| S048 | `OSKextRemoveKextBootstrap` 返回 |
| S126 / S127 / S128 | S048 观察器返回 / `mbuf_tag_init` 返回 / 启动日志调用完成 |
| S129 / S130 | 进入 `arm_vm_prot_finalize` / 即将保护 PRELINK_TEXT |
| S131 / S132 | PRELINK_TEXT 保护调用返回，即将处理 PLK_DATA_CONST / 第二次保护调用返回，尚未分配栈 |
| S133 / S134 | 栈分配、切换及 BOOTDATA 释放返回，待保护最终 DATA_CONST / `arm_vm_prot_finalize` 返回 |
| S135 / S049 | 延迟释放返回 / `machine_lockdown` 返回。S049 在本版是中途标记 |
| S136 | POST 列表和执行包装函数均已返回。包装函数可跳过测试，单凭此格无法判断是否运行了测试 |
| S137 | `zalloc_iokit_lockdown` 已返回，主动停驻在通用匹配之前。尚未启动系统 |

**按表中顺序读。** 下排新增的 S136、S137 两个绿格分别位于 x=608–619 和 624–635，夹在 S049 白格与 S126–135 十个绿格之间。上排 D2 的 CRC 包括阶段，不覆盖左侧字模、下排和右端标签。文字可能覆盖旧格，缺格时按各区域可独立核对的内容记录。最后可见帧不能当作故障 PC。

介质由 141 项变为 146 项。Mac 与盘上 `EFI/UniXNU/unixnu.before-pre-match.toml` 各留一份旧菜单。新增 `PreMatch.efi`、内核、设备树和原信任缓存，核验后才切换菜单。140 个旧非菜单文件未变，只读重挂回验 146 项并正常弹出。复核回执用 `python3 -B tools/denali_prematch_receipt.py`，只读本地记录，无需再写盘。

本帧用 `python3 -B tools/denali_prematch_live.py` 结合本机私有原图和构建复验。普通照片用 `python3 -B tools/denali_frame_photo.py 原图路径`。字模受倾斜影响时可对原尺寸 BMP 另用 `python3 -B tools/denali_oblique_photo.py 原尺寸.bmp`。若上下排或字模冲突，按区域单列证据。只核对色带用[上排工具](tools/denali_wire_photo.py)。各工具不判定菜单标题，标题与部署回执须另行核对。

## 已观察 · 单核 XNU text hint（实机 S049）

[IMG_0290](evidence/denali-text-hint-live.json) 的菜单为 `Denali XNU text hint - terminal test`，已单独核查标题、字模、上下排和右端标签。D2 为 `d2bb0201 00000000 ff312c30`，CRC16 为 `2c30`。恢复全局默认值，仅调整内层 `__TEXT` 初始映射后同样到达 S049。该版主动停在此处，未测到 S049 观察器返回。

[该轮 USB 回执](evidence/denali-text-hint-usb.json)记录 136→141 项。135 个旧非菜单文件未变，旧菜单另存 Mac 和盘上 `EFI/UniXNU/unixnu.before-text-hint.toml`。复核用 `python3 -B tools/denali_text_hint_receipt.py` 和 `python3 -B tools/denali_text_hint_live.py`。无需重跑。

## 已观察 · 单核 XNU hint off（实机 S049）

[本轮 USB 回执](evidence/denali-hint-usb.json) · [现场解码](evidence/denali-hint-live.json)。标题为 `Denali XNU hint off - terminal test`。沿用 protection split 的内核和 EFI，在菜单中追加 `use_contiguous_hint=0`。D2 为 `d2bb0201 00000000 ff312c30`，CRC16 为 `2c30`。S042–049 八格白、S126–135 十格绿、八个青格和四绿标签齐全。已经从 `machine_lockdown()` 返回并显示 S049，未确认 S049 观察器恢复、POST 或通用匹配。

本次只读预检 135 项。旧菜单另存 Mac 和盘上 `EFI/UniXNU/unixnu.before-hint-off.toml`。原 EFI、内核、设备树、信任缓存等 134 个非菜单文件未变。只读重挂回验 136 项后正常弹出。复核用 `python3 -Bu tools/denali_hint_usb.py` 与 `python3 -B tools/denali_hint_receipt.py`，不重复部署。

## 已观察 · 单核 XNU protection split（最后可见 S130）

[部署](evidence/denali-protection-usb.json) · [同版实测](evidence/denali-protection-live.json)。照片同时可见 `protection split`、`XNU PROTECTION` 和 `window-auto=0`。独立测量字模和色块，同样读到 `d2bb0201 00000000 ff82676e`。本版 S131 在 PRELINK_TEXT 保护返回后绘制，S132 在 PLK_DATA_CONST 保护返回后、栈分配前绘制。新菜单仍用这套定义。模拟中已找到能产生相同终帧的断言，原图不提供实机异常 PC。

该次 SanDisk 使用不同接口。按该端口重新绑定，设备序列号、厂商、型号、卷 UUID、容量和分区拓扑均与旧回执匹配。只读核验 130 项，旧菜单另存 Mac 和盘上 `EFI/UniXNU/unixnu.before-protection-split.toml`，载荷核对后才切换菜单。只读重挂核验 135 项，129 个旧非菜单文件未改。已正常弹出。仅本地复核用 `python3 -Bu tools/denali_protection_usb.py` 和 `python3 -B tools/denali_protection_receipt.py`，不重复部署。

## 已观察 · 单核 XNU lockdown interval（最后可见 S130）

[上一版回执](evidence/denali-lock-interval-usb.json) · [同版照片解码](evidence/denali-lock-interval-live.json)。4032×3024 原图中，字模 S130、两种几何读出的 `d2bb0201 00000000 ff82676e` 和累计格一致。S042–048 白，S126–130 绿，S049 与 S131–135 未亮。CRC16 `676e` 通过。上次 S131 位于两次保护调用之后，S132 位于换栈之后。下一步只能由新标题下的照片判读。

## 已观察：单核 XNU cache counts（实机最后可见 S048）

[现场候选与构建清单](evidence/denali-cache-counts-candidate.json) · [独立无盘模拟](evidence/denali-counts-tcg.json) · [实际部署回执](evidence/denali-cache-counts-usb.json) · [实机原图解码](evidence/denali-cache-counts-live.json)。**已取证，不重跑、不重复写盘。**

这次的 4032×3024 原图显示 `Denali XNU cache counts - terminal test`。字模半径 0/1/2 均为 **S048**。上排三点透视半径 0/2/4、独立逐字节半径 0/2/5 一致：`d2bb0201 00000000 ff301f01`，CRC16 `1f01`。返回时阶段 `0xb`、绘制时 `0xf`，四个独立标签全绿，AppleImage4 返回 0。两个布尔量都为真，静态成功数 2、工程成功数 1。总数与原输入的三个模块一致，不是条目数。下排 S042–S048 七个白格、S049 对应采样区暗，另有八个青色返回格，不代表八个扩展均加载成功。

**不能断言卡在 `machine_lockdown()`。** S048 在 `OSKextRemoveKextBootstrap()` 之后绘制，不证明 S048 标记函数已恢复 TTBR0 并返回。核对实际 fileset 后，标记调用在 KC+`0x5263db4`，下一条调用是 `mbuf_tag_init`，其后有启动日志、KC+`0x5263de4` 的 `machine_lockdown` 调用，再到 KC+`0x5263dec` 的 S049 标记。S049 也会在拒绝绘制时终止。照片没有提供异常 PC、完成时长或保护切换结果。[窄窗口模拟](evidence/denali-lockdown-tcg.json)另验返回路径，不能补全现场缺失阶段。

- `python3 -Bu tools/denali_counts_usb.py` 只检查本地文件。实机版两次内核、两次 EFI 逐字节相同，手动菜单默认 CPU features、无超时自动启动。受检的 39 段代码包含原认证路径、计数显示、停点、保护切换和下一个未执行的驱动匹配入口。
- 原 SanDisk 起初没有发布存储介质。单独重新枚举这只已弹出的设备后，核对了新连接、端口、型号、序列号、UUID、容量和拓扑。首次本地复核因 Mac 空间不足 12 GiB 停止，未进入设备查找或预留连接。空间恢复后，唯一一次 USB 事务先只读核验 120 项，在本地和盘上备份旧菜单，写载荷后切换菜单，只读回验 125 项并正常弹出。119 个旧非菜单文件未变。没有强卸、重置集线器或直接发 SCSI 命令。
- `python3 -Bu tools/denali_counts_live.py` 用固定原图、同版双构建、USB 回执和原始模拟日志复核，标准输出是照片结果，标准错误是独立对照。只访问本地文件。字模、下排和右端标签都不在 CRC 范围内；不搜索 CRC 或修位。
- S046 = `load_static_trust_cache()` 返回；S047 = 初始化到 `STARTUP_SUB_LOCKDOWN` 返回；S048 = `OSKextRemoveKextBootstrap()` 返回；S049 = `machine_lockdown()` 返回，停止在 `PE_lockdown_iokit()` 启动一般匹配前。没有有效显示也不会放行到后续阶段。
- 早期 S111/S054/S059 仍是旧加载前后标志包。S046–049 改为成功计数包；首字第 20、21 位分别是原函数已调用和至少一个模块成功，静态、工程成功数分别在位 8–15、0–7，255 是饱和值。第二字仍是 AppleImage4 返回码。用 `denali_counts.decode()` 校验三种采样半径、标签及 CRC；不得根据旧 S046 或模拟结果补位。计数不足时无法单凭此包区分具体的提前返回、错误或跳过分支。
- 现场 fileset 在 virt 仅执行至七格早期 VM。另一个 C2 客体用同一个观察对象验证 2880 像素宽的 RAM 色带和三个原始加载成功日志。独立窄窗口客体保留现场的 `start.o`、`arm_vm_init.o`、`machine_routines.o`，只替换两个启动观察单元；S049 时三张显示页表都能读、写地址转换不再匹配，50 页 800×600 GOP 显存仍可写。核对实际 S049 字模和四个下排阶段格共 11264 个像素。该客体不画 2880 宽的包，也不证明实机 OLED 已通过。

- 本次重新枚举工具仅用于已核对的旧设备实例，现已失效。以后没有两个匹配的 `IOMedia` 时不得据旧盘号或型号操作。部署连接一经预留不可复用，异常即停。
- [独立 C2 调度记录](evidence/denali-matching-tcg.json)显示 PE 返回不代表根设备已经匹配，BSD 入口也不代表 CPU 注册完成。不要仅把停点移到 S050 或 BSD；现场中断门控保持独立。

## 已观察：单核 XNU return code（S046）

[候选清单](evidence/denali-return-code-candidate.json) · [独立无盘 C2 对照](evidence/denali-return-tcg.json) · [新连接及部署回执](evidence/denali-return-code-usb.json)。已只读核验 115 项基线、双备份、先写载荷再切换菜单，重新只读挂载核验 120 项后正常弹出。114 个旧非菜单文件未变。不要重复部署。

**已完成，不重测。** [本次实机照片](evidence/denali-return-code-live.json)同时显示 `Denali XNU return code - terminal test`、`S046` 和四个绿色标签。两种几何独立读取上排 `d1abffff 00000000 ff2e9250`，CRC16 `9250` 一致。原 AppleImage4 `startfunc` 返回码为 **0**。同一包保存的返回时阶段为 `0xb`，绘制时为 `0xf`，证实 v2 接口在原调用返回后赋值。不是由上次 S111 照片拼接而来。

[第一次更新](evidence/denali-return-code-usb-attempt-1.json)在写入前被 macOS loginwindow 拒绝卸载。按机主单次授权[卸载并检查](evidence/denali-return-code-usb-detach.json)后正常弹出。没有物理拔插；Mac 只对这只已弹出的 SanDisk 重新枚举，建立新 USB 会话。存储接口重新配置后，查询身份和就绪状态均成功，无需发送 LOAD。恢复系统驱动后重新核对了序列号、端口、容量和卷 UUID。新会话的部署没有强制卸载。

- `0xff/0xff` 和下排八个青格表示八个安全扩展（含 AMFI）的加载请求及返回均已观察到，并不记录各自的返回码。32 位返回码只属于 AppleImage4 的原启动函数。
- S046 在 `trust_cache_runtime_init()` 和 `load_static_trust_cache()` 返回后、进入 lockdown 前。用原配方独立重编的 `kern_trustcache.o` 与两次链接所用对象逐字节一致：当前路径要求 Image4 和 AMFI 接口非空、AMFI 的 TrustCache 接口版本至少为 2。**这是由已通过的检查推断，不是直接记录注册调用或版本。** 静态加载函数有提前返回与跳过分支，不能从 S046 推断三个模块都已加载。
- `python3 -B tools/denali_return_live.py` 只用本地照片、构建、回执和原始日志。字模用半径 0/1，过宽窗口会跨笔画；上排透视采样用 0/2/4，独立逐字节采样用 0/2/5。标签没有 CRC。独立 C2 重放输出到 stderr，不是实机跟踪。
- 下一版用独立的成功计数包观察后续阶段，见上节。不要把这张照片按新包格式解码。

## 已观察：单核 XNU method fix

[候选与历史版本关联](evidence/denali-method-fix-candidate.json) · [原盘回验](evidence/denali-method-fix-usb.json) · [实机照片解码](evidence/denali-method-fix-live.json)。110→115 项只读回验、109 个非菜单旧路径不变。复用上一版内核、观察器及原始信任缓存；种子规范化后仅在 /chosen 末尾追加含 NUL 的 `crypto-hash-method = sha2-384`，加载器同步调整两个布局检查。

`python3 -B tools/denali_method_live.py` 核验 **S111，绿绿红绿**：原 AppleImage4 启动调用已返回，第一接口已赋值；到该停点未见 v2 赋值。旧版 S111 只画标签，不含返回码或 CRC。两组[正常 C2 对照](evidence/denali-method-tcg.json)中 v2 注册入口均在原调用返回后出现，第三格红不能判定失败。实机未达到 BSD 或用户态。勿重跑。

## 已观察：单核 XNU panic reason

[模拟与双构建](evidence/denali-panic-reason-candidate.json) · [原盘回验](evidence/denali-panic-reason-usb.json) · [一次实测的两张照片](evidence/denali-panic-reason-live.json)。上排逐字模精确读取 `L:PANIC: NON-SENSICAL CRYPTO HASH METHOD:`，下排 CRC 通过，KC+0x49715f4 对应本版 XNU 调试器陷阱。原单核 ADT 缺少对应 OS profile 的属性。独立模拟删去该字段复现原 panic，原位保留或在末尾补回均到达 BSD 入口。此菜单已被 method fix 取代。

只针对上轮已确认的调用者、格式位置及阶段。上行 `E:` 表示 XNU 早期 vsnprintf 的既有输出，`L:` 表示较晚的字符输出；只看首行，最多 108 格，字母大写化，数字及过长字母数字串遮蔽，末端紫色 T 表示截断。文字无 CRC，不猜测问号对应的原值。若无文字，则看上排调试请求色带；下排仍是 EC0 数据，新陷阱位置 `0x49715f4`。无输出不等同于无 panic。原有 AppleImage4 代码段、认证和 XNU 陷阱都保留。

## 已观察：单核 XNU debug request

[本轮实测](evidence/denali-debug-request-live.json) · `python3 -B tools/denali_request_live.py`。上下排各自 CRC 和独立逐字节采样通过。上排 `b25a08d4 c04e8489 e33faa07`：操作为 DBOP_PANIC，主调用者位置为 KC+0x25a08d4，属于 AppleImage4 的 __text；格式位置 KC+0x4e8489 在同组件的 __cstring，仅为 `%s`。下排 `a49715e0 e7ffdeff dfe44ddf` 在本轮 XNU 的 DebuggerTrapWithState+0x110。确认 panic 来自该组件，不知道字符串实参或具体失败原因。无需重跑。

[双构建与模拟对照](evidence/denali-debug-request-candidate.json) · [部署回执](evidence/denali-debug-request-usb.json)。承接 EC0 版，原 100 项先验，备份旧菜单后新增四个文件，切换菜单；105 项只读回验，99 个旧非菜单项不变，已弹出。不再部署。默认仍是 CPU features，无倒计时。

旧版 **Denali XNU debug request - terminal test** 已被 panic reason 取代。下排沿用 EC0，只有原复制成功且指令为 `0xe7ffdeff`、请求记录完整时才在上排显示另一份 96 位记录。上下排各自有起止标记和 CRC。上排报告操作类型、是否有调用者、首选或回退位置、格式或消息在集合中的位置；不解引用这些地址，不记录参数。偏移无效用 `0xfffffff`，不得当地址解释；回退位置不能当成 panic 原始调用者。新构建陷阱偏移为 `0x49715e0`，不能套用上次地址。

## 已观察：单核 XNU EC0 记录

[实机解码](evidence/denali-ec0-field-live.json) · `python3 -B tools/denali_ec0_live.py`。本次 S107/E004 两种几何取样和 CRC 一致：`a49715a4 e7ffdeff dfe492f0`，相对偏移 `0x49715a4` 指向这次部署的 XNU `_DebuggerTrapWithState+0xf0`，匹配 `debug.c:757 TRAP_DEBUGGER`。右端绿绿红红：武装、第一接口已赋值；未观察到 v2 赋值或返回。不是 SIMD 或 GIC 指令，不能从该指令确定 panic 或具体调用者。不可回填更早的 E014。无需重跑。

[离线证据](evidence/denali-ec0-field-candidate.json) · `python3 -Bu tools/denali_ec0_usb.py` 默认只核对本地材料。两次内核构建一致；原始信任缓存不变。相同内核的 virt 路径在 `arm_vm_init` 返回后停下；另两次独立 EL1 小程序用模拟保存帧、复制结果和 RAM 显示区做正反例，**不是实机异常复现**。菜单演练停在默认 `cpu-features`，无倒计时。[本轮 USB 回执](evidence/denali-ec0-field-usb.json)已核验。不要使用旧版 VM 或 IIDR 菜单。

原 SanDisk DENALIP2 已按 IIDR 95 文件回执只读核对、本地和盘上双份备份，添加独立驱动、内核、单核 ADT 和原信任缓存，最后切换菜单。100 项重新只读挂载回验，94 个非菜单旧路径不变，已弹出。未改内盘、ESP 或启动变量。不再运行 `--deploy`。

旧菜单 **Denali XNU EC0 record - terminal test** 已被上面的 debug request 版取代。

新版本的 EC0 粗标记为 **E004**，不是旧版 E014。只有原 COPYIN 成功且同帧、PC、PSTATE、KC 范围等检查通过，才输出下行绿起点、96 位及紫终点；无完整记录不得推断指令。右端四格分别表示已武装、第一接口赋值、v2 接口赋值、调用已返回，绿为是、红为否，独立于 CRC。已武装不证明已进入回调；S111 是原调用返回后的终止点，不代表返回成功。FPEN 是观察时采样。旧照片不适用此格式。

## 已观察：CPU0 PPI27 IIDR

[实机照片与解码](evidence/denali-timer-iidr-live.json) · [95 文件只读回验及弹出](evidence/denali-timer-iidr-usb.json) · [模拟、指令核对与双构建](evidence/denali-timer-iidr-tcg.json)。已确认 **Denali CPU0 PPI27 IIDR - terminal test** 对应的 ARMED、GTDT、棋盘格、绿色完成格及三排数据。无需重跑或重新部署。

- 两种取样复核全部 96 位，三排为 `001fd055 / 47000070 / 47000070`。WETMSIPA 仍为 10101010：PPI27 电平、禁用、挂起、非激活，CNTV_CTL 低三位 5。这里不含 CPU 接口读数。
- 两个不同地址的 32 位读数均与 [Qualcomm Gunyah 公开虚拟 GIC](https://github.com/quic/gunyah-hypervisor/blob/254727746fce809aba0e629a13711a954b246968/hyp/vm/vgic/src/vdevice.c#L32-L38) 完全吻合：Implementer=0x70、ProductID=0x47（字符 G），修订与变体为零。后续按虚拟接口评估兼容性；不推断物理 GIC 型号、固件修订或前两次异常原因。


## 已观察：CPU0 PPI27 ECHO

[实机照片与解码](evidence/denali-timer-echo-live.json) · [91 文件只读回验及弹出](evidence/denali-timer-echo-usb.json) · [模拟与双构建](evidence/denali-timer-echo-tcg.json)。版本和 GTDT 清楚，绿格，97 格九框及绿通道独立插值复核通过。无需重跑。

- 三排 `001fd055 / 73fff800 / c1088400`，完成六项。第五项 `+0x418` 读 ICC_CTLR_EL1 到 x2，保留低 21 位 **0x88400**，重复打包的低两位相符。第六项 `+0x424` 读同一寄存器到 x3，**只显示低三位 0**，与第五项相符，不能推断全值相同。
- 两版 4096 字节 Mach-O 仅文件偏移 0x624 不同：BPR 的 0x63 变为 0x83，仅改变 MRS 的 op2。第六项位置、x3 和打包路径并非必然失败。前两次异常根因仍未知；本次不读 BPR1、HPPIR 或 IAR。
- PPI27 电平、挂起、禁用、非激活，组位 1、优先级 0，分发器组转发与 IGRPEN1 均关。PMR=0xf8，RPR=0xff。绿格不表示中断送达。

## 已观察：CPU0 PPI27 BPR

[实机照片与解码](evidence/denali-timer-bpr-live.json) · [87 文件只读回验及弹出](evidence/denali-timer-bpr-usb.json) · [模拟与双构建](evidence/denali-timer-bpr-tcg.json)。确认 BPR 版本、GTDT 和亮青格。97 格九个中心框均 625/625，另用绿通道插值复核 96 位。无需重跑。

- 三排 `001fd055 / 02000000 / a173f840` 与 SYNDROME 完全相同，但两个版本的 ARMED 文字和实机页不同。本次完成五项，偏移 0x40 指向 `marker.text+0x424` 的 **`d538cc63: mrs x3, ICC_BPR1_EL1`**；上次是 `d538cc42: mrs x2, ICC_HPPIR1_EL1`。两次均为 EC=0、IL=1、ISS=0，不能据此认定两个寄存器都不支持或确定根因。
- 本次 CTLR 在第五项已读完，青格只保留低两位 0；BPR1、扩展 CTLR、优先级字节、RPR 无可用值。PPI27 仍读到禁用、挂起、非激活，组转发和 IGRPEN1 关闭。参考 ArmCpu 初始化是**写** BPR1，不能由本次读取异常推断写入或 IRQ 结果。

## 已观察：CPU0 PPI27 SYNDROME

[实机照片与解码](evidence/denali-timer-syndrome-live.json) · [83 文件只读回验及弹出](evidence/denali-timer-syndrome-usb.json) · [模拟及双构建](evidence/denali-timer-syndrome-tcg.json)。GTDT、版本、青格、97 个格子中心及独立插值复核吻合。无需重跑。

- 三排 `001fd055 / 02000000 / a173f840`。完成 5 项，ELR 偏移 **0x40**，指向 `marker.text+0x424`（Mach-O 文件偏移 0x624），对应 `d538cc42: mrs x2, ICC_HPPIR1_EL1`，不是后面的打包或加计数。**该次读取没有有效 INTID。**
- ESR 低 32 位 `0x02000000`：EC=0（原因未知）、IL=1、ISS=0。与未定义访问相容，不是 EC=0x18，不能归因于某个高异常级、硬件缺失，也不能推断 IAR1 访问结果或解释 AppleImage4。
- PPI27 禁用、挂起、非激活，组转发和 CPU 接口 Group 1 使能均关。SRE 低三位=7，PMR=0xf8，ICC_CTLR 低两位=0。青格不含优先级字节或 RPR。参考 ArmCpu 的 SGI 自检和睡眠等待有 HPPIR1 读取；正常 IRQ 入口读的是 IAR1。暂不采用前两条路径，不能把 IAR 当只读替代。

## 已观察：CPU0 PPI27 ICC

[实机照片与解码](evidence/denali-timer-icc-live.json) · [79 文件只读回验及弹出](evidence/denali-timer-icc-usb.json) · [23 个无盘模拟场景、10 次复跑、5 次独立 EFI 启动及双构建](evidence/denali-timer-icc-tcg.json)。同一张照片可核对 GTDT、`PPI27 ICC`、棋盘格、青格及三排 32 位数据。无需重跑。

- 三排读数为 `001fd055 / 73fff800 / a1000000`。PPI27 电平、Group 1、挂起、禁用且非激活。优先级字节 0，GICD、GICR 的 RWP 均为 0。分发器组转发关闭。此次没有 PPI16–31 全位图。
- PFR0.GIC=3，完成 5 项：SRE 低三位=7，PMR=0xf8，RPR=0xff，IGRPEN1=0，CTLR 低两位=0。PPI27 单独使能、分发器组转发和 CPU 接口 Group 1 使能分别读到关闭，不能据此推断交接前状态。
- **青格 + 完成数 5**：本地同步异常落在第六项范围，起始指令是 `mrs x2, ICC_HPPIR1_EL1`。该项没有可信读数，不能把 24 个零解释为 INTID 0。这版只显示完成计数，不能断言具体异常指令或异常类别；未确认、清除或投递中断。

## 已观察：CPU0 PPI27 STATUS

[实机照片与解码](evidence/denali-timer-status-live.json) · [75 文件只读回验及弹出](evidence/denali-timer-status-usb.json) · [模拟及构建](evidence/denali-timer-status-tcg.json)。[首次卸载遭拒](evidence/denali-timer-status-readiness.json)与成功部署是两次接入。同一张照片包含 GTDT、五行完整数字、`PPI27 STATUS + ROUTE`、绿格及 96 个数据格。顺序校验字 `D23F59E0` 通过，无需重跑。

- v1 定位成功。按 26、27、29、30、27、27 调用六次，均返回 **`0x8000000000000003`（EFI_UNSUPPORTED）**。PPI27 的输出初值分别为 FF、00、01，最终字节各等于其初值，均未成功；单改初值未解决问题。这不表示 PPI27 硬件不受支持。
- v2 定位返回 **`0x800000000000000E`（EFI_NOT_FOUND）**。未调用 v2 getter，A2、B2 全零只是占位。两个协议均没有给出交接前的使能状态。此版本 A/B 是每种接口的两组三次查询，不是 SOURCE 的采样窗口前后。
- GTDT 仍为 virtual=27、flags=0x4、physical=30、rev=2。交接后 WETMSIPA=10101010、CTLR=0xd0、TYPER 低半=0x001f；PPI16–31 挂起/激活/分组/使能为 0800/0000/ffff/0000。与此前两次独立 ROUTE、SOURCE 启动的可见位一致，不确定 pending 来源或中断投递。

## 已观察：CPU0 PPI27 SOURCE

[实机照片与解码](evidence/denali-timer-source-live.json) · [71 文件只读回验及弹出](evidence/denali-timer-source-usb.json) · [模拟、双构建及菜单](evidence/denali-timer-source-tcg.json)。同一张照片可确认 GTDT、四行数字、`PPI27 SOURCE + ROUTE`、绿格和 96 个数据格。两套校验均通过。无需重跑。

- GTDT 报告虚拟 27、flags 0x4、非安全物理 30、rev 2。1.65 秒前后 DXE 均报告 10 ms。165 次 CVAL 变化在 192,021–192,025 ticks，合计 31,683,684。相对偏移区间 [191,612, 192,022] 包含 192,000。
- I 行按窗口前 v1/v2、窗口后 v1/v2 排列；每字四个字节依次对应 26、27、29、30。实测 **06060606 / 03030303 / 06060606 / 03030303**：v1 成功定位，但八次 getter 都没有返回 EFI_SUCCESS；v2 的两次定位均不成功。06/03 是探针分类，**不是原始 EFI_STATUS，也不是禁用**。没有交接前使能读数。
- 交接后绿格、WETMSIPA=10101010、CTLR=0xd0、TYPER 低半=0x001f。PPI16–31 的挂起/激活/分组/使能为 0800/0000/ffff/0000。仅 27 挂起，Group 1，禁用、未激活。与独立的 ROUTE 启动一致，不能证明曾投递或由谁置位。这次未采 PAIR。
- QEMU 四次成功启动的两个接口都报告四源启用，两组查询之间仅见固件确认 27；这与本机协议返回不同，不能代填。

## 已观察：CPU0 CNTV PERIOD

[实机照片与解码](evidence/denali-timer-period-live.json) · [67 文件只读回验及弹出](evidence/denali-timer-period-usb.json) · [39 组宿主对照、5 次 QEMU EFI 启动、双构建及菜单](evidence/denali-timer-period-tcg.json)。照片中 `CNTV PERIOD + PAIR`、三行文字、绿格及全部 120 个数据格可核对。19 字校验和正确，无需重跑。

- 1.65 秒窗口两侧的 DXE 查询均成功，均为 **10 ms**（100,000 个 100 ns，即 192,000 ticks）。165 次变化的步长为 192,021–192,024，合计 31,683,642 ticks，与首尾领先量之差 89,783−86,141 加上 31,680,000 相符。
- 若每次新 CVAL 等于相邻有效读取间的某个计数加固定偏移，偏移必须落在 **[191,610, 192,022]**，包含 192,000。QEMU 四次成功启动的交集均为空。这不证明实机由 DXE 写入，也不把 21–24 ticks 的差当成实测中断延迟。
- 同次首次 EBS 成功，CTL=1→5，复读稳定且未饱和。CVAL 净增 **30,465,346 − 57,864 − 7,650,177 = 22,757,305 ticks**；118 步最多 22,658,832，119 步至少 22,850,499。排除只累加参考步长，但不能推出改成 5 ms。举例：每次到期后等 22 ticks 再按当时计数加 192,000，做 117 次；再等到期后 98,731 ticks 同样重设一次，随后不再更新，也能重现相同端点。这是算术反例，并非中间过程的观测。
- [退出通知对照](evidence/denali-timer-notify-tcg.json) **仅 QEMU**：正常时 PRE / BEFORE / EXIT / POST 的 CTL 均呈 1 / 1 / 0 / 0。错误首键下，两次尝试各有一次 BEFORE，只有第二次有 EXIT 和 POST。不跨尝试拼接，不假设本机固件通知顺序相同。实机不注册回调。

## 已观察：CPU0 CNTV TRACK

[实机照片与解码](evidence/denali-timer-track-live.json) · [63 文件回验](evidence/denali-timer-track-usb.json) · [模拟及菜单](evidence/denali-timer-track-tcg.json)。全景中 `CNTV TRACK + PAIR`、三行文字、绿格及 120 个数据格均可核对，19 个十六进制数的校验和正确。无需重跑。

- UEFI 仍在运行时，在 31,680,001 ticks（约 1.65 秒）内观测到 165 次 CVAL 变化。增量 **192,021 / 192,022 / 192,023 / 192,024** ticks 分别出现 **29 / 65 / 65 / 6** 次。屏幕只列出后三种；余下 29 次的总和正好是最小值的 29 倍。相邻增量有 7 对相等，不是严格交替。相邻有效读取最大间隔约 4.049 ms，丢弃 164 次复读不一致的样本。不是逐次写入记录。
- 同次首次 EBS 成功，两侧复读稳定，CTL=1→5，未饱和。计数增加 29,990,602 ticks，PRE 距比较值 129,247，POST 超出 7,874,863（410.149 ms）。**CVAL 净增 21,986,492 ticks**。即使允许上述范围内的步长任意排列，114 步最多 21,890,736，115 步至少 22,082,415，仍不相容。
- 退出净增量约为窗口平均增量的 114.499686 倍。接近半步不是改成 5 ms 的证据。两个窗口间有打印与地图处理，未采样 EBS 内部，不知道谁改写过定时器，未访问 GIC。

## 已观察：CPU0 CNTV CADENCE

[实机全景、近照与解码](evidence/denali-timer-cadence-live.json) · [59 文件回验](evidence/denali-timer-cadence-usb.json) · [模拟及菜单](evidence/denali-timer-cadence-tcg.json)。两张照片按一次启动计。全景有 `CNTV CADENCE + PAIR`、三行数字和完整色格；近照的数字和每排前 30 位均吻合。无需重跑。

- M 后、最终地图前，选中样本跨度 970,702 ticks（50.557 ms），最大相邻有效读取间隔 31,683 ticks，跳过 6 次复读不一致，初始 DAIF=0x300。六个 CVAL 增量为 **192,023 和 192,022 交替三轮**，平均 10.001172 ms。七个 `L=CVAL−CNTVCT` 均正，S=0。`D[i]+L[i]−L[i+1]` 还原的是**计数读取间隔**，相加与 DT 相符。
- 同次启动首次 EBS 成功，绿色、三项未饱和。CTL=1→5，PRE 还差 159,409 ticks，POST 已超 7,743,055 ticks（403.284 ms），计数增加 31,045,936 ticks（1,616.976 ms）。**CVAL 净增 31,045,936 − 159,409 − 7,743,055 = 23,143,472 ticks**。
- 两个步长并非整数倍关系，不套用单一步长检验。即使允许任意排列，120 步最多 23,042,760，121 步至少 23,234,662；实测在两者之间。排除无回绕、无重设且只累加这两种步长的模型，不能据此认定由谁、何时、如何改写。每次变化可能包含多次更新；两个窗口之间有打印和地图处理。未访问 GIC，不说明 PPI27 来源。

## 已观察：CPU0 CNTV PAIR

**本次退出 UEFI 前，虚拟定时器还没到期；退出返回时，它已经到期，且比较值变了。** [实机照片与解码](evidence/denali-timer-pair-live.json) · [55 文件部署回执](evidence/denali-timer-pair-usb.json) · [模拟与菜单](evidence/denali-timer-pair-tcg.json)。已确认 `MARKER ARMED: ... CNTV PAIR: PRE / POST / SPAN`、棋盘格、绿色完成格和三排各 40 位。无需重跑。这是合成诊断，不是 XNU 启动。

| 同一次启动，首次 EBS 调用成功 | 标志（低位在左） | 实测读数，时间按 19.2 MHz 换算 |
| --- | --- | --- |
| PRE | `10000010`（0x41） | CTL=1，已启用、未屏蔽、未到期；计数器距当时的比较值还差 94,020 ticks（4.897 ms） |
| POST | `10110010`（0x4d） | CTL=5，已启用、未屏蔽、已到期；计数器已超过此时的比较值 7,738,088 ticks（403.025 ms） |
| SPAN | `10101110`（0x75） | 两侧各自复读一致，控制位 ENABLE/IMASK 相同，64 位 CVAL 不同；计数器增加 30,396,281 ticks（1,583.140 ms） |

三个数均未饱和。由两个端点的 `CNTVCT − CVAL` 和计数增量可得 **CVAL 净增加 30,396,281 − 94,020 − 7,738,088 = 22,564,173 ticks**（约 1,175.217 ms）。如果比较值没有移动，POST 应超出 30,302,261 ticks。[离线回放](evidence/denali-timer-pair-replay-tcg.json)中，两种输入都是绿格且 CTL 都为 1→5，但固定比较值的画面有 16 位与照片不符。绿格本身不能区分这两种情况。

PRE 在最后地图检查后、调用前；POST 在成功返回并屏蔽 DAIF 后、进入 `DarwinEnter` 之前。探针不写定时器、不访问 GIC。两次计数读数之差不是精确的 EBS 耗时；比较值的净变化不说明谁改过、改了几次、何时改的，也不证明中间控制位未变。本次没有 PPI27 读数，不能把此前 DWELL 的持续挂起归因于这次的到期状态。

[本地 EDK2 源码对照](evidence/denali-timer-pair-reference.json)中，仅按固定 10 ms 或 5 ms 从旧 CVAL 累加无法得到本次差值；该源码不是本机固件。后续 CADENCE 用同一次启动、最终地图之前的短窗口只读采样，比较 UEFI 仍在运行时的 CVAL 变化与交接两端的差异。不清 pending，不开放 IRQ。

## 已观察：CPU0 PPI27 ROUTE

**本机固件声明的 EL1 虚拟定时器确为 INTID 27。** [实机照片解码](evidence/denali-timer-route-live.json) · [51 文件部署回执](evidence/denali-timer-route-usb.json) · [模拟与菜单](evidence/denali-timer-route-tcg.json)。已见 `GTDT: virtual=27 flags=0x4 physical=30 rev=2`、`PPI27 ROUTE: entry CTLR TYPER`、棋盘格和绿色完成格。无需重跑。GTDT 在 M 之前读，三排色格为同一次启动退出 UEFI 后的顺序采样；合成探针不是 XNU。

| 原图白＝1、蓝＝0；各组低位在左 | 读数 | 含义 |
| --- | --- | --- |
| 入口 WETMSIPA | `10101010` | 唤醒写与屏障返回；PPI27 电平；CNTV 启用、未屏蔽、到期；中断未使能、挂起、非激活 |
| GICD_CTLR 低 8 位 / GICD_TYPER 低 16 位 | `0xd0` / `0x001f` | SecurityExtn=0，符合单安全状态视图，DS=1、ARE=1；Group 0 和 Group 1 转发使能均为 0 |
| PPI16–31 pending / active | `0x0800` / `0x0000` | 只有 INTID 27 读到挂起；该范围未见激活 |
| PPI16–31 IGROUPR0 / enable | `0xffff` / `0x0000` | 全部读作 Group 1，均未单独使能；不是分组寄存器全零的情形 |

每个 PPI 位图是寄存器高 16 位右移后的值，位 11 对应 INTID 27。首排 I/P/A 复用了位图对应的读数，不是独立的第二轮采样。PPI27 的单独使能和分发器组转发开关都读到关闭；挂起不等于投递。未读 RWP、CPU 接口组使能或优先级，未开放 IRQ，未清中断、改 CNTV 或写内盘。

[新增 Group 0/1 对照](evidence/denali-timer-group-tcg.json)：只在 QEMU 夹具内更换 PPI 分组，保留组转发和 PPI 禁用。两组都在仅有到期源时得到屏蔽期八次全低，有额外软件挂起时八次全高。模拟器与实机的 CTLR、TYPER 并非全值相同。**不能把本次分组倒推到早前 DWELL，也不能由同色判断软件锁存。** 后续 PAIR 已独立观察交接两端的 CNTV，未延长屏蔽或清位。

[第三方 Surface Pro 11 X1E80100 GTDT](https://raw.githubusercontent.com/aarch64-laptops/build/53f0518d694fadacaaad40a30ac65c31784459f2/misc/microsoft-surface-pro-11/acpi/gtdt.dsl) 声明 virtual=27、flags=0x4、physical=30、rev=2。156 字节校验和通过；平台计时器数为零，尾部另有 ACPICA 零长度警告，仅读固定字段，不遍历子表。**这不是本机固件读数**。Linux DT 的低有效与该表的高有效标签不同，但 Linux GICv3 的 PPI 配置在两种电平模式下均清 edge 位，不能据此判定反相或走线错误。见[原始表字节、核验与规范出处](evidence/denali-timer-route-reference.json)。

## 已观察：CPU0 PPI27 DWELL

[实机照片](evidence/denali-timer-dwell-live.json) · [部署](evidence/denali-timer-dwell-usb.json) · [计时对照](evidence/denali-timer-dwell-tcg.json)。首格黄、入口 `10101010`，第二排 `11111111`，第三排 `0000000000000000`。按 19.2 MHz CNTVCT，八次采样至少跨 153600 ticks（8 ms）。每次 PPI27 pending 都是 1，均通过 CTL=7、比较值未变检查；恢复后 CTL=5，比较值未变，PPI27 电平、未使能、非激活，读到挂起。第三排全蓝只说明没有一个 PPI 在入口、屏蔽末次、恢复核对三个读点呈 `1→0→1`，**不是全部未挂起**。不证明采样之间没有下降，也不能按 QEMU 同色判定软件锁存。无需重跑。

[Arm 定时器](https://developer.arm.com/documentation/ddi0601/latest/AArch64-Registers/CNTV-CTL-EL0--Counter-timer-Virtual-Timer-Control-Register)明确 IMASK 不改变 ISTATUS；[GIC 规范](https://developer.arm.com/documentation/ihi0069/latest/)中的 ISPENDR0 和 ICPENDR0 均读挂起状态，不能将后者当作软件锁存专用读口。[本机 Linux DT](evidence/surface-host.txt) 与 [X1E80100 DTS](https://github.com/torvalds/linux/blob/v6.18/arch/arm64/boot/dts/qcom/x1e80100.dtsi) 和 [绑定顺序](https://github.com/torvalds/linux/blob/v6.18/Documentation/devicetree/bindings/timer/arm,arch_timer.yaml)一致：第三项 EL1 virtual 为 PPI 相对编号 11，即 INTID 27。

## 已观察：CPU0 PPI27 IMASK

[本次实机照片](evidence/denali-timer-imask-live.json) · [部署](evidence/denali-timer-imask-usb.json) · [模拟](evidence/denali-timer-imask-tcg.json)。首格黄、入口 `10101010`。根据 IMASK 版分支，CTL 读回为 5→7→5，屏蔽期间连续 64 次读 PPI27 pending 都为 1，恢复后比较值与入口一致，PPI27 仍是电平、未使能、非激活且读到挂起。没有写 PPI 或开放 IRQ。与 QEMU 额外软件挂起对照同色，但这些读取没有计时，不能认定锁存、持续高电平或具体来源。无需重跑。

## 已观察：CPU0 PPI27 snapshot

[本轮照片](evidence/denali-timer-snapshot-live.json) · [快照部署](evidence/denali-timer-snapshot-usb.json) · [模拟](evidence/denali-timer-snapshot-tcg.json)。绿格表示采样完成。白＝1、蓝＝0，**W E T M S I P A = 1 0 1 0 1 0 1 0**：WAKER 唤醒写与屏障返回，PPI27 电平触发；CNTV 已启用、未屏蔽、已到期；PPI27 未使能、已挂起、未激活。快照没有改 CNTV 或 PPI。顺序采样与到期输出维持 pending 相符，但不能排除独立软件挂起，也不能据此推断其他启动的状态。

## 已观察：CPU0 PPI27 clear-active v2

[IMG_0239](evidence/denali-timer-clear-active-live.json) 的横排三格为紫、蓝、蓝；[当次部署](evidence/denali-timer-clear-active-usb.json) · [模拟对照](evidence/denali-timer-clear-active-tcg.json)。首格更接近代码 7（CNTV 已启用），相机色差不足以完全排除代码 6（沿触发）。两个蓝格表示没有清 pending 或 active 的写入回执，不能据此判断两位是 0 还是 1。不重跑此版。

**历史判读**：[定时器信号](evidence/denali-timer-field-live.json)蓝 → [只读预检](evidence/denali-timer-preflight-live.json) WAKER 忙 → [唤醒版](evidence/denali-timer-wake-live.json)见 pending → [旧 clear 版](evidence/denali-timer-clear-live.json)见 active。这些是不同启动，不能拼成一次状态变化。旧 clear 的条件写偏移错为 `+0x600`，未部署的旧 clear-active 还误用 `+0x700`，均已停用，**不要执行备份菜单的旧探针**。v2 使用 SGI/PPI 帧的 `ICPENDR0 +0x280` 和 `ICACTIVER0 +0x380`，只写位 27。

## 已完成实机：单核只读 GIC 调查

**DENALIP2 已只读回验；Surface 本轮实测通过，无需复跑。** [照片判读](evidence/denali-gic-field-live.json)：三条色带与绿格齐全，两个 redistributor 的 affinity 为 `0x0` / `0x100`。 [部署回执](evidence/denali-gic-field-usb.json)记录 15 个文件；[本地验收清单](evidence/denali-gic-field-readiness.json)绑定 `build/gic-field-bundle-9t3rccpz/overlay/` 四个文件、回滚菜单和两种受控异常的模拟结果。现场只读三处 GIC 类型寄存器；不开次核、不编程 timer、不发 SGI、不写 GIC，也不接管 NVMe。

1. **写前**：只识别 USB 总线、可移除的 `USB Cruzer Force`，整盘精确 `30,765,219,840` 字节，FAT32 卷名 `DENALIP2`。动态核对整盘和分区，不假设 `disk4s1`；缺失、不唯一或任何信息不一致就停止。先只读挂载，核对现行 `EFI/UniXNU/unixnu.toml` 为清单的 `prior_menu_sha256`，以及 fallback、`SimdMarker.efi`、原 Mach-O/ADT、`CpuFeatures.efi`。不符合预期不要替换菜单。
2. **部署与回滚**：把原活动菜单逐字节备份到本机和 `EFI/UniXNU/unixnu.before-gic.toml`；若介质上已有该名而内容不同则停止。先复制三个新 payload，回验后最后切换 `unixnu.toml`。不动旧载荷、fallback 或固件变量。卸载，再只读挂载，逐项核对 `verified.json` 的四个摘要、回滚菜单和旧载荷，确认旧字节未改再弹出。回验不过不插 Surface；只能在同样识别、回验的 U 盘上恢复旧菜单。
3. **Surface 操作**（仅部署回验后）：从 USB 冷启动，手动选 **Denali GIC survey - read-only terminal test**，确认；只有看到 `MARKER LIVE: M within 30s` 才短按 **M**。不要选默认的 CPU features。画面稳定后拍**一张全屏照**（左上棋盘格、右侧三条色带和最下方状态格要清晰），不用数格。停驻后长按电源关机。若拒绝、黑屏或只有棋盘格，也拍全屏，不重复试、不改 Secure Boot。
4. **解读**：三条色带依次编码 `GICD_TYPER`、redistributor 基址的 `GICR_TYPER`、基址加一个 stride 的 `GICR_TYPER`，白=1、蓝=0，从最高位起。绿格只说明三条读指令均返回；红是当前 EL 数据中止，紫是其他异常。无状态格不归因，只记录最后一条完整色带。读到有效 affinity 不代表可用 IRQ、路线归属或双核就绪。本轮未授权内盘写入或实机双核。

## 历史 U 盘：XNU VM stages - batch test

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
