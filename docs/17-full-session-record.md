# 17 · 完整会话记录：实操、结果、未完成与猜测

> 2026-11-30 · 本文是 `docs/00` 章程下的完整附录，覆盖本次会话的全部实操、证据、失败、未完成事项与假设。
> 设备：vivo X Fold3 Pro（PD2337B / V2337A，SM8650）
> 最终系统：OriginOS 4 `PD2337_A_14.0.18.7.W10.V000L1`，内核 `6.1.57-android14-11-maybe-dirty`

## 1. 初始状态与目标

- 起点：设备为 OS5（`PD2337B_A_15.1.19.1`），已取得临时 root（99491），目标是沿用 X Fold2 的经验，改 `devinfo` 完成 BootLoader 解锁。
- 5.10 代已知事实：`devinfo` magic `ANDROID-BOOT!`，`0x0d=is_unlocked`、`0x0e=is_unlock_critical`；写 1 后重启进“device is corrupt”，recovery 清数据后 orange 解锁。

## 2. 阶段 1：devinfo 解锁尝试（失败）

### 2.1 写入

- 用 99491 的临时 root 在进程内打开 `/dev/block/by-name/devinfo`，写：
  - `offset 0x0d = 0x01`
  - `offset 0x0e = 0x01`
- 写入前镜像：`devinfo.before.img`，4,096 B，SHA256 `1d477375acc2d7c73ebc79da44ceeea7bfd04de74086c772ce571eca7ddfeef`。
- 回读确认 `write_rc=1/1 after=0x0d:01 0x0e:01`。

### 2.2 重启后的现象

- 设备没有进入 5.10 的 “device is corrupt / Repair system” 修复屏。
- 直接停在 fastboot；`fastboot getvar unlocked` 返回 `yes`。
- 随后无论重启系统还是进入 recovery，都回到 fastboot。

### 2.3 当时的错误处理（教训）

- 使用了 `fastboot -w`、`fastboot format:ext4`、`fastboot flash boot_b/init_boot_b/vbmeta_b…`、`fastboot --set-active=a` 等操作。
- 这些操作没有恢复启动，反而让槽位/数据状态更乱；后续一度卡第一屏、过热，recovery 自检报 `System check FAIL`（`--mount System fs_type invalid`）。
- 教训：写解锁标志后必须走“关机 → 硬件键 recovery → 清除数据”，不要用 fastboot -w/format 代替。

## 3. 阶段 2：抢救与恢复

1. 刷回原始 devinfo（`fastboot flash devinfo devinfo.before.img`），设备恢复可进 recovery，但仍无法正常启动。
2. 设备进入 vivo 官方修复模式，自动下载并安装 OS5 `PD2337B_A_15.1.19.1`，系统恢复。
3. 用 vivo 降级工具重新下载并刷入 OS4 `PD2337B_A_14.0.18.7`，设备回到 OS4，数据清空。
4. 关键校验：
   - OS4 包 SHA256 `b78c22be7d0692c5a98ffeefa51be5f827811f2257fc0637da0bfd802f94f240`（7,718,080,693 B）。
   - 官方降级工具缓存中的同版本包哈希与本地一致，证明包未损坏；“安装包数据损坏”是本地升级通道拒收侧载包，不是字节损坏。
   - OS5 包 SHA256 `94c87de7a8d619c21b32cb32e61ab1dae9601010790fc766e3a440e34c830060`（8,712,335,541 B），保留用于日后升级。

## 4. 阶段 3：重新提权（99491 临时 root）

### 4.1 前置

- `/dev/uhid` 存在，wacom 驱动内置，shell 在 uhid 组。
- 先零写 `selinux_state` 使 SELinux Permissive：
  - `selinux_state` 相对 base `0xffffffc008000000` 偏移 `0x244a5c0`，工具内部 `-7`，传 `0x244a5c0`。
- 再零写 `__tracepoint_sys_exit.funcs`（偏移 `0x22c31e7`，内部 `-7` 后落在 `+0x40`），中和 vivo vr.ko 的 sys_exit 探针。

### 4.2 运行

- `exp99491 --profile ./cve99491.profile`：
  - trace 窗口抓 cred（bytes_req=184）与 LSM blob；
  - euid oracle 命中 live cred；
  - 依次写 `cred+0x36/0x3a/0x3e` 补 caps。
- 本机 profile 关键值：
  - `worker_link=0xffffffc008c1a7a4`、`kaslr_idx=2288`
  - `dev_evbit=40`、`dev_swbit=200`、`dev_sw=464`
  - `dev_num_vals=1528`、`dev_max_vals=1532`、`dev_vals=1536`
  - `cred_req=184`、`blob_req_min=24`、`blob_req_max=32`、`avc_req=72`
  - `cred_euid_off=0x10`、`cred_cap1=0x36`、`cred_cap2=0x3a`、`cred_cap3=0x3e`、`cred_fsuid_off=0x1c`
- 证据：日志 `[+] live cred 0xffffff… via euid oracle`；`glk-root-ok.txt` 记录 `euid=0 read=4096 magic=ANDROID-BOOT!`。

### 4.3 注意

- 子进程一旦 `exec` 会把 euid 降回 2000；所有块设备读写必须在 euid0 进程内直接 `open/read/write`，不能 `system()`/`exec`。
- 重启后 SELinux 恢复 Enforcing、vr 探针恢复，需要重新 poke。

## 5. 阶段 4：分区取证

- 在 uid0 进程内直接读块设备，导出 52 个分区到 `/data/local/tmp/vivo_dump`，再 `adb pull` 到 `device_dump/`，约 2.1 GB。
- 分区命名是 A/B 后缀（`abl_a/abl_b`、`boot_a/b`、`vbmeta_a/b` 等），不是无后缀；第一版脚本因用无后缀名全部 MISSING。
- 关键分区与哈希：

| 分区 | 大小 | SHA256 |
|---|---|---|
| devinfo | 4,096 | `029ee32d6dc4c877be2205ea42cc002cc6378e6b7519c9c33cc9c11ee88fdc9b` |
| uefivarstore | 524,288 | `7e65f71404464dbbe2082b5f6941a45def4eb1e4dc832c9c6fc1937d89c9e52c` |
| qmcs | 31,457,280 | `3db9c9f665481b0678ff3f6d4a83689867e27da12b1dcc3031163ef4ac518452` |
| persist | 100,663,296 | `377c2079531cd4cb47524472ccac5b4564c265890c1e32612c1a23d1536c998c` |
| abl_a | 16,777,216 | `aad1b76e7a41cbcf7ea183f8c536109dcc2e5cf3aca7f04cfd89814a43e0c27e` |
| uefisecapp_a | 2,097,152 | `47bdd405df0b2544a41be6574b5f3d7ce67c0dc5d846f9109a6950a85e6f55f0` |

- `abl_a` 前 401,408 B 与 OS4 包内 `abl.img` 逐字节一致，其余为 0 填充。
- `devinfo` 当前 `0x0d=00 / 0x0e=00`、`0x0f=01`、**`0x90=00`**、`0xca0=01`（2026-12-02 复测 `device_dump/devinfo.img`：`0x90` 为 `00`，原记录 `01` 系早期读数，以 dump 为准）。

## 6. 阶段 5：ABL 逆向与鉴权

### 6.1 启动决策

- ABL 内字符串：
  - `device is unlock,do not allow boot!`（VA `0xb231c`，引用 `0x785a8`）
  - `save unlock auth begin/end`、`clear unlock auth end`
  - `verify pass in unlock!`、`device is locked but auth is not cleared, need to clear again!`
  - `Fail to read secure partion`、`androidboot.device.authstate=`
  - `hedgehog`（解锁公钥名）、`chocolate`（EDL 公钥名）
- 启动决策（0x78394–0x785dc）：
  - `0x78564: cbz w21`、`0x78568: tst w19`；当 `w21`（鉴权失败）与 `w19`（已解锁）都非 0 时打印 fatal 并拒绝启动。

### 6.2 鉴权函数

- `0xa8d60`：
  - 读取 UTF-16 字符串 **`secure`**（`0xc9dba` 起到 `0xc9dc5` 为 `73 00 65 00 63 00 75 00 72 00 65 00`，即 `s e c u r e`；原文只读了前 3 个字符而误记为 `sec`，见 docs/20 §8 的更正）；该串与 `emac`、`imagefv` 相邻，是一张分区名表，所以读的是 **`secure` 分区**；
  - 分配 2048 B，要求数据长度 `0x400`；
  - 调用 `0x15950 → 0x15070` 做 RSA 验签；
  - 返回 `w0 = w20`（0 通过、非 0 失败）。
- 结论：**unlock auth 是 vivo 私钥签名的 `secure` 分区数据**（长度 0x400），ABL 用内置公钥验签；仅改 devinfo 两字节无法通过。

## 7. 阶段 6：efisp / uefivarstore 漏洞包分析

- 包：`vivo_unlock_NekoYuzu.zip`，502,814 B，SHA256 `ecba0446e528f8268b8c5ce195ae27b6b691500a1d4340d0de7cdad962e5a52b`。
- 内容：
  - `qmcs/efisp/Preload.efi`（53,248 B）
  - `qmcs/efisp/BDS.efi`（409,600 B）
  - `persist/efisp/LinuxLoader.efi`（806,912 B）
  - `persist/efisp/tools/{ArbTools,BLTools,RebootTools}.efi`
  - `src/Preload/Preload.c`、`src/varstore_fs.py`
- 机制：
  - `CP_INV_NONINV_DEBUG_FUSE` 未烧断 → VerifiedBootDxe 从 devinfo 读解锁状态；uefisecapp 从 uefivarstore 读 UEFI 变量。
  - Preload 关闭 PMIC PON watchdog、创建自身 Boot####、设置 BootNext、加载 `\efisp\BDS.efi`；BDS 扫描 FAT/ext4 分区加载 patched LinuxLoader。
- 平台不匹配：
  - `LinuxLoader.efi` 构建路径 `SM8975/PD2606`（iQOO 16）；
  - `BDS.efi` 来自 gbl_root_canoe（canoe = SM8750）；
  - gbl_root_canoe 仓库 Wiki 明确只支持 SM8845/SM8850，不含 pineapple（SM8650）。
- 本地 gbl_root_canoe 源码已克隆到 `third_party/gbl_root_canoe`（仅作研究参考，不进入版本库）。

## 8. 阶段 7：写入与回退实验

### 8.1 fastboot 锁态限制

- `fastboot getvar partition-type:uefivarstore` → `raw`，`partition-size` → `0x80000`。
- `fastboot flash uefivarstore device_dump/uefivarstore.fresh.img`：
  - `Sending 'uefivarstore' (512 KB) OKAY`
  - `Writing 'uefivarstore' FAILED (remote: 'Flashing is not allowed in Lock State')`
- 结论：锁态 fastboot 不能作为变量库/分区的回退通道。

### 8.2 uefivarstore 无害写入

- 用 `varstore_fs.py` 在最新 dump 中加入 `TestVar=HELLO`，打包后 `selftest` 返回 IDENTICAL。
- uid0 进程内写 524,288 B，回读哈希一致（`7777d2c2aee3c32f2739edb5059e444e18a64479932b8713c43070bd7d05e7a8`）。
- 重启后 Android 正常启动，`TestVar` 在 6 个 bank 中保留。
- 结论：分区可写、写入合法数据不破坏启动，但“可写”不等于“UEFI 会读”。

### 8.3 BootNext / Boot#### 试验

- 自建无害测试 EFI（PE32+ AArch64，只设置 `BootTestRan` 变量后返回），放入 qmcs FAT16（根目录 `TEST.EFI`）。
- 构造 `Boot0001`（qmcs 分区 23、起始 LBA 246826、GUID `4e2485d0-8669-ca49-bae1-31ba657f787f`、`\TEST.EFI`）与 `BootNext=0x0001`，写入变量库。
- 重启后：
  - Android 正常启动；
  - `BootTestRan` 不存在；
  - `BootNext` 原值未变；
  - 变量库从未出现 `BootCurrent`/`BootOrder`。
- 当时结论：stock BDS 没有读取我们写入的启动变量。后续发现测试 EFI 的设备路径节点类型错误；该结论已降级为未决，见本文勘误与 `docs/14`。

> **后续勘误（2026-12-13）**：本记录 §8–§10 对 `BootNext` 未消费及变量后端的判断受测试 EFI 设备路径节点类型错误影响；这些是当时的观察/推断，不是已证实的后端结论。修订后的事实与判定边界见 `docs/14`、`docs/16`、`docs/23`。

## 9. 阶段 8：UEFI 解包与 QcomBds 逆向

- `uefi_a.img`（5 MB）在 0x1000 处是一个 FV，内含两个 gzip 压缩的 FV 镜像（约 3.8 MB、6.2 MB）；递归解压后提取出大量 ARM64 DXE 驱动 PE。
- 其中 `QcomBds`（126,976 B）确认是启动管理器：
  - 字符串：`[QcomBds] Enumerating all boot options`、`Removing from BootOrder`、`BootNextSize == sizeof(UINT16)` 等。
  - BootNext 处理函数（0x21c0–0x2270）：GetVariable("BootNext") → 大小必须 2 → 删除 BootNext → 设置 BootCurrent → 加载 `Boot####`。
- 这与“boot manager 不处理 BootNext”的假设相反；当时根据以下观察提出了 **UEFI 变量服务没有使用 uefivarstore** 的推断：
  - 多次重启后分区哈希不变，没有 BootCurrent/MTC 等 UEFI 写入；
  - 我们写入的 BootNext 对 BDS 不可见。
- 旧推断（待复核）：本机 `CP_INV_NONINV_DEBUG_FUSE` 已烧断，uefisecapp 使用 RPMB 作为变量后端；该推断因 BootNext 测试的设备路径缺陷而降级，不能视为事实。

## 10. 事实 / 推断 / 未知

### 事实

1. devinfo 两字节写入后设备进入 fastboot，ABL 打印 `device is unlock,do not allow boot!`（静态字符串 + 启动决策代码）。
2. ABL 的 `0xa8d60` 做 RSA-2048 验签（2048 B 分配、0x400 长度、`0x15950→0x15070`、`hedgehog`）。
3. uefivarstore 可从 Android root 写入，TestVar 持久化；旧测试中 BootNext 重启后仍存在，但设备路径节点类型错误，因此不能据此确认 BDS 是否读到变量。
4. 锁态 fastboot 拒绝 `flash uefivarstore`。
5. QcomBds 代码确实处理 BootNext/BootCurrent。
6. 解包出的 UEFI 驱动中未发现 `efisp`/GBL/LinuxLoader 的直接加载标记；存在的 `mPreloadRamPartitionTableEntryCount` 是内存表字段，不是 `Preload.efi` 链路证据。
7. gbl_root_canoe 只支持 SM8845/SM8850；漏洞包 LinuxLoader 为 SM8975/PD2606。

### 推断（附可信度）

| 推断 | 可信度 | 依据 |
|---|---|---|
| 本机 debug fuse 已烧断，变量后端为 RPMB | **未决（旧推断已降级）** | 旧实验观测与该假设相符，但 BootNext 设备路径测试有缺陷，证据不足 |
| efisp 路线需要 patched ABL 或厂商 GBL 逻辑 | 中高 | ABL/XBL/UEFI 无 efisp 字符串；gbl_root_canoe 仅支持新平台 |
| 网上“可以”针对的是其他平台/已 patch ABL 的设备 | 中 | 与包内二进制/仓库支持范围一致 |
| 0xca0 是 6.1 新增的 devinfo 字段 | 低 | 仅见 0xca0=01，含义未知 |
| 仅写 0x0d（不写 critical）可能绕过鉴权 | 低（未测试，不建议） | 鉴权看的是 auth，不是单个标志位 |

### 未知

- `uefisecapp` 选择 RPMB/uefivarstore 的具体熔丝位与判断逻辑（未完成逆向）。
- ABL `vivo_get_fuse_info!` 是否能通过 fastboot/日志读取熔丝状态。
- 加 `BootOrder=[0001]` 后 BDS 是否会尝试加载（高风险，未做）。
- 是否存在其他 EFI 注入点（如 persist/efisp、分区标签、preload 机制）。
- 6.1 ABL 的 unlock auth 是否在所有固件版本都存在（未对比 OS5/OS4 ABL）。

## 11. 未完成事项（按优先级）

1. **确认熔丝状态**（离线）：逆向 `uefisecapp_a.img` 的 `GetVarstoreHackFlags` / `qsee_is_sw_fuse_blown`；逆向 ABL 的 `vivo_get_fuse_info!`，找 fastboot 或日志侧可读的字段。
2. **确认 efisp 是否存在其他加载路径**：解压 XBL/UEFI 全部段，搜索 partition GUID 读取与 `Preload`/`efisp` 相关代码；检查 `persist/efisp` 是否被某驱动扫描。
3. **BootOrder 试验**（需设备，高风险）：只在确认前述结论后考虑；失败可能停在菜单/黑屏，fastboot 不可恢复。
4. **SM8650 平台移植**：获取 pineapple EDK2 平台包，移植 BDS/LinuxLoader；或利用本机 stock LinuxLoader（已提取并 patch 鉴权）配合其他加载器。
5. **patched ABL 路线**：评估 gbl_root_canoe 的 `patch_abl` 是否适用于 PD2337B ABL；即使可 patch，锁态无写入通道。
6. **清理测试残留**（可选）：qmcs 中 `TEST.EFI`、uefivarstore 中 `TestVar/Boot0001/BootNext` 均为无害残留；可在下次连接时恢复备份。
7. **fuse 状态的动态佐证**：若日后能进入 UEFI Shell/自定义 EFI，读取变量服务后端或调用 `qsee_is_sw_fuse_blown`。

## 12. 资产清单

### 本地保留（不进入版本库）

| 资产 | 位置 | 大小/哈希 |
|---|---|---|
| 分区转储（52 个） | `device_dump/` | 约 2.1 GB |
| OS4 全量包 | `rom/PD2337B_A_14.0.18.7…zip` | 7,718,080,693 B / `b78c22be…` |
| OS5 全量包 | `rom/PD2337B_A_15.1.19.1…zip` | 8,712,335,541 B / `94c87de7…` |
| 漏洞包 | `vivo_unlock_NekoYuzu.zip` | 502,814 B / `ecba0446…` |
| 漏洞包解压 | `vivo_unlock_NekoYuzu/` | 1.4 MB |
| gbl_root_canoe 源码 | `third_party/gbl_root_canoe/` | 142 MB |
| 99491 源码/二进制 | `third_party/hapt-99491/` | 含 GPL-2.0 上游代码 |
| Stock LinuxLoader | `out/LinuxLoader_pd2337_stock.efi` | 1,011,712 B / `aae2382c…` |
| 鉴权绕过补丁 | `out/LinuxLoader_pd2337_norv.efi` | `3d467485…` |
| 测试 EFI 工程 | `out/uefi_test/` | 含 test.c、test.efi、qmcs_new.img |
| UEFI 解包产物 | `out/uefi_unpack/` | 含 QcomBds PE、gzip 解压 FV、反汇编 |

### 版本库保留

- `README.md`、`LICENSE`、`SECURITY.md`
- `docs/00`–`docs/18`
- `scripts/parse_abl.py`（解析工具，不含镜像）
- 所有第三方组件的许可证说明与哈希，而非二进制本体

## 13. 经验与风险

1. **vivo 6.1 不再是 5.10 的“两字节解锁”**：鉴权 token 是 RSA 签名的 `sec` 数据。
2. **锁态 fastboot 几乎什么都不能写**：不能作为回退通道；回退只能靠 Android 启动后的临时 root。
3. **可写 ≠ 可生效**：uefivarstore 能写，但 UEFI 变量后端可能是 RPMB；必须验证“写入是否被读取”。
4. **efisp/GBL 依赖平台**：工具包与 gbl_root_canoe 都不支持 SM8650；网上结论不能跨平台照搬。
5. **写分区前必须证明回退**：本次因 Android 始终能启动才没有变砖；无 9008 可用。
6. **数据风险**：解锁/恢复/降级多次清空数据；所有结论以设备当前 OS4 为基线。
