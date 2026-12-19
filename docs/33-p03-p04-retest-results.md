# 33 · P0-3 / P0-4 真机复测结果（2026-12-15）

> 设备：PD2337B / OS4 14.0.18.7 / 内核 6.1.57 / slot _a / locked / green
> 前置：docs/32（stage 守护进程 + frp 取证 + qmcs/misc 写入）。
> 本轮做了两次重启验证：P0-3（qmcs EFI）与 P0-4（修正后的 BootNext 变量库）。

## 1. P0-3：qmcs EFI 枚举实验（结果：未命中）

写入：`qmcs` = `out/qmcs_efi_new.img`（FAT16，`EFI/BOOT/BOOTAA64.EFI` = 2560 B 测试载荷 test.efi，
sha `6ce1c45a…`；`misc` 的 `bootonce-bootloader` 已清零，sha `4f6df6cd…`）。写入回读一致后重启。

重启后（`device_dump/stage-20261215-2/`，UEFILOG1 = Boot Cycle 81，即本次启动）：

- logfs 里 **没有** `Enumerating all boot options` / `Adding new boot/driver option` / `Booting option` / `BOOTAA64` / `TEST.EFI` 任何一行；
- 启动流程：`BDS Entry [2925]` → … → `LinuxLoader.efi` 直接 `Run LinuxLoader@CFE9F000` → 正常 Android；
- `qmcs` 分区内容重启后仍是我们的镜像（sha `6ce1c45a…`），`misc` 保持清零（sha `4f6df6cd…`）；
- `devinfo` 未变（sha `029ee32d…`）；`BootTestRan` 变量不存在。

**结论**：qmcs 上的 `\EFI\BOOT\BOOTAA64.EFI` 未被 BDS 枚举/执行。结合静态分析
（docs/32 §3.5.1）：QcomBds 的启动决策在 `0x1e18` 函数先走 `DefaultBDSBootApp` 路径
（`0x1f0c` 读 `DefaultBDSBootApp`，`0x14c84` 加载），`BootNext`/`BootOrder` 逻辑在 `0x21dc` 之后；
本次启动 logfs 的 debug 级别下没有出现 BDS 枚举日志，**但也没有任何执行我们载荷的副作用**
（`BootTestRan` 不存在），故判定该路线在 qmcs（非 ESP 类型分区）上**不成立**。

**边界**：不能排除"BDS 会枚举但 logfs 的 debug mask 过滤了日志、且我们的 test.efi 因为
路径节点/卷类型不匹配没被加载"。但结合 P0-4 也失败，更可能的解释是 BDS 根本不扫描非 ESP 卷，
且 `DefaultBDSBootApp` 直接固定加载 LinuxLoader。

## 2. P0-4：修正后的 BootNext / BootOrder 变量库（结果：未命中）

写入：`out/uefi_test/uefivarstore.bootnext_fixed.img`（由 `scripts/make_bootnext_retest.py` 与
`varstore_fs.py set/pack` 生成，sha `30206450…`）：
- `Boot0001`：设备路径节点 Type `03`→`04`（Media/HardDrive），其余 92 字节不变；
- `BootOrder` = `01 00`（新增）；
- `BootNext` = `01 00`（原值，替换以触发 UEFI 的变量更新路径）。

写入后回读一致（sha `30206450…`），重启。

重启后（`device_dump/stage-20261215-3/`，UEFILOG1 = Boot Cycle 81/82）：

| 变量/状态 | 重启后结果 |
|---|---|
| `BootNext` | 仍为 `01 00`（**未被 BDS 删除**） |
| `BootOrder` | 仍为 `01 00`（未被改写） |
| `BootCurrent` | 不存在 |
| `BootTestRan` | 不存在 |
| logfs 的 `Booting option` / `Fail to start BootNext` / `Enumerating` | 0 行 |

**同时观测到的 UEFI 变量写入**（把写入镜像与重启后分区对比，仅 42 字节差异）：

- `p0_b1` / `p2_b1` 的 DStr 头 `sync` 79→81、`age` 3→1、`MTC` 0x4f→0x51、`RunCycles` 0x4f→0x51，以及 4 处 CRC/时间戳类字段被 UEFI 重算；
- 其余 bank（b0 等）未变。

这意味着 UEFI 运行时**确实读写这个 `uefivarstore` 分区**（至少 Qualcomm `882f8c2b…` 变量组的
MTC/RunCycles），但我们写入的 `8be4df61…` 组（标准全局变量 GUID）里的 `BootNext`/`BootOrder`
**没有被 UEFI 的 BDS 消费**。

### 2.1 关键推论

1. BDS 读 `BootNext` 的 GUID 确实是 `gEfiGlobalVariableGuid`（`8be4df61-93ca-11d2-aa0d-00e098032b8c`）：
   0x3bfc 包装函数把 x1（GUID 参数）换成 BDS 数据段 `0x1d0c8` 处的 16 字节（已核对 = 8be4df61…）。
2. 既然我们写入的 BootNext 没有被消费，说明 **VariableDxe 的变量服务不从 `uefivarstore` 分区
   读取 `8be4df61…` 组的标准变量**（否则 BDS 读到后应当删除 BootNext、写 BootCurrent）。
3. `uefivarstore` 分区里被 UEFI 更新的是 Qualcomm 组变量（MTC/RunCycles 等）——可能是
   VariableDxe 的"变量同步/回写"目标，或该分区只是 Qualcomm 组变量的实际存储。
4. VariableDxe 的字符串里同时有 `ScmCmdVar.c`、`qcom.tz.uefisecapp`、`ScmSlowsyscall() failed`、
   `VarStoreQseeStorId`、`Varstore partition %g - #handles = %d` 等——**变量服务可能经 SCM 调
   uefisecapp TA（TZ）读写变量**，TZ 侧的存储（RPMB/受保护分区）才是真正的变量库；
   `uefivarstore` 分区可能是其中的质量/同步部分。

### 2.2 待验证

- 在 VariableDxe 中追踪 `VarStoreQseeStorId` 的值（QSEE storage partition ID）及其与
  docs/30 的 KM partition（0x4b4d3232）是否相关：若相同或可经 Keymaster 0x202/0x203 读写，
  则可绕过 Android 侧直接改 UEFI 变量（需要进一步研究）。
- 验证 `uefivarstore` 是否真的是"变量镜像"：写一个无害的 Qualcomm 组变量（如改 MTC）看是否被
  UEFI 覆盖（判读变量后端归属）。

## 3. 设备状态（写本文档时）

- Android 正常启动，adb 已授权（用户 12:27 确认）；
- SELinux 当前 Enforcing（重启后恢复），临时 root 已由 `stage.py launch` 重新拿到（euid 0，守护进程在跑，abstract socket `cve99491-stage2`）；
- `qmcs` = 我们的 EFI 测试镜像（6ce1c45a）；`misc` = 清过 bootonce（4f6df6cd）；
  `uefivarstore` = bootnext_fixed 镜像（30206450 → 重启后被 UEFI 改写为 4173372a）；
  `devinfo` 未变（029ee32d）。

## 4. 产物

- `device_dump/stage-20261215-2/`（P0-3 后）：`logfs.bin`、`misc.bin`、`qmcs.bin`、`uefivarstore.bin`、`devinfo.bin`、`xbl_sc_logs.bin`
- `device_dump/stage-20261215-3/`（P0-4 后）：`logfs.bin`、`uefivarstore.bin`、`misc.bin`
- 对比：`out/uefi_test/varstore_work`（写入前）、`varstore_verify`（写入后）、`varstore_after_P03`、`varstore_after_P04`
- `out/uefi_test/STATE-1420.txt`（本轮阶段状态记录）
