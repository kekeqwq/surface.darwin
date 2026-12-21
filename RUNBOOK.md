# Surface Pro 11 Denali — 现场联调

**当前停在 P2 结果确认。不要按旧版手册清盘、写 ESP、改启动变量或运行 drain。**

## 已观察到的结果

机主提供的 [P2 屏幕记录](evidence/p2-denali-screen.json) 显示 `P2 OBSERVED`、`P2 MSE/BME=1111 BAR=64 PF=0`、`DENALI-P2 DONE`。可定位的 PCI I/O 句柄中，根端口和三星 NVMe 身份检查通过，二者的内存解码与总线主控均开启。端点 BAR0 为 64 位、不可预取。发现阶段会跳过定位失败的句柄，未证明枚举完整。

本次为 `pci_visible.py` 生成的约 15 秒停留版，不是标准压缩包。`DONE` 在停留和返回之前打印。请记录随后是固件界面、原系统启动、报错还是停滞；不需要为此重跑。不要发送解锁密钥。

## 尚不能执行的步骤

- 旧 `pci_drain.c` 从 PCIe 配置空间读取链路字段，不是 NVMe BAR0 的 CSTS。不得把 `DRAINED` 当作控制器排空或固件退权。需重新设计并验证。
- DenaliShadow 是独立的内存诊断，须另验固件可解析的路径与返回流程，不是系统引导器。
- `install_acceptance.py` 的离线计划通过不代表具备安装条件。`install_gpt_plan.py` 只读回本地稀疏镜像，不核验实盘；`boot_default_plan.py` 不读写固件。ESP 计划缺少 DarwinBoot 驱动，合成 Data 常规文件为空，APFS 角色只是声明。原根认证仍为 `EAUTH=80`。
- 在真实设备交接、合格系统根、持久 Data 及安装流程获验证之前，不执行内盘迁移。原厂默认内置冷启、独立登录和可操作桌面仍未验证。
