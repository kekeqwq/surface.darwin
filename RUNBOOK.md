# Surface Pro 11 Denali — 现场联调手册

所有离线计划已就绪（`python3 -Bu tools/install_acceptance.py` 应报 `all_offline_pass: True`）。
以下步骤**只在机主亲手操作时进行**，按顺序来。每一步预期输出不符就停，不要改固件设置重试。

## 0. 前置

- Surface 插电，单独准备一个 **FAT32 U 盘**（可格式化）。不要复用已有 ESP / NixOS 介质。
- 预期 sha（Mac 上 `shasum -a 256` 核对）：
  - `build/p2-usb/P2-DENALI-USB.zip` — `a0d1956d3dcd2f392a369fbfe398c2c08093cb7202b83072cc760815cbb59266`
  - `build/drain-usb/DRAIN-DENALI-USB.zip` — `0f3312d21aa1fcb385822c28467849b266e070e3deb062258f2d44738230f7bb`
  - `build/denali-shadow-usb/DenaliShadowESP.img` — `05cbee5004e65c1dd7b0ca9f41d762170ac4c762f9e2664149bacc6458198700`
  - `build/esp-install/DenaliInstallESP.img` — `4c5d4a94a471285c33e28b7be95ff701c4e91e14ecec92edaf4eeec260bac650`

## 1. P2 一次性 USB 探针（PCIe 身份）

1. 解压 `P2-DENALI-USB.zip` 到 U 盘根目录（`EFI/BOOT/BOOTAA64.EFI`）。
2. Microsoft 固件菜单：音量减一次性 USB 启动。
3. 预期：`DENALI-P2 ENTER` → 结果行 → `DENALI-P2 DONE` → 返回菜单。
4. 若被拒或无正常返回：停，不改固件设置。

## 2. PCIe drain 探针

1. 解压 `DRAIN-DENALI-USB.zip` 到 U 盘根目录（同为 `EFI/BOOT/BOOTAA64.EFI`）。
2. 一次性 USB 启动。
3. 预期：`DENALI-DRAIN ENTER` → `DRAIN …` → `DENALI-DRAIN DONE`。
   - `DRAIN ACTIVE`：链路仍通（正常，固件未退权）。
   - `DRAIN OBSERVE`：身份门未通过。
   - `DRAIN DRAINED`：链路在窗口内排空（罕见，需记录）。

## 3. DenaliShadow 诊断启动链

1. 把 `DenaliShadowESP.img` 写到 U 盘（`dd if=DenaliShadowESP.img of=<USB> bs=1m conv=sync`，**先核对目标设备**）。
2. 一次性 USB 启动。
3. 预期：UniXNU 菜单 → 投影接受 → 明确拒绝返回 → 第二次菜单。无 EBS、无内核执行。

## 4. 内盘安装（清盘）

仅在机主当次授权后进行：

1. 核对唯一目标设备（三星 NVMe，512 B 扇区，1953525168 扇区）。
2. 按 `build/install-gpt-plan/Denali1TB.img` 的布局写 GPT（ESP 2048..2099199、Darwin 2099200..1953523711）。
3. 写后用 `python3 -Bu tools/install_gpt_plan.py` 读回核对。
4. ESP 内容：`build/esp-install/DenaliInstallESP.img`（1 GiB FAT32）写到 ESP 分区。
5. 默认启动：`python3 -Bu tools/boot_default_plan.py` 给出的 BootOrder/Boot####，由机主现场确认后写入；写后只读捕获 + `boot_default.verify` 核对。
6. APFS 四角色（System/Data/Preboot/Recovery）按 `tools/install_apfs_plan.py` 在容器内建，System 封印 + 快照。

## 5. 验收

- 冷启从内置 ESP 启动（无菜单/覆盖）。
- Data 持久化：写入 → 正常卸载 → 回读。
- 登录 + 可操作桌面。

三项全过才算首版完成；`tools/install_acceptance.py` 的硬件项应逐项由 `NOT YET` 变为实测证据。
