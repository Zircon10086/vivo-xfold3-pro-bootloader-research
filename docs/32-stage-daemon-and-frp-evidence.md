# 32 · 2026-12-15 真机取证：frp/启动日志实证、stage 守护进程、qmcs 写入与重启

> 本轮目标：拿到 euid0 持久命令通道，只读核对悬而未决的运行时问题（frp 后端、Keymaster 状态源、UEFI 变量后端、BDS 行为），随后执行 P0-3（qmcs EFI）与 P0-4（BootNext 修正）。
> 纪律：写入前备份 + sha256，写后回读校验；仅写 `misc`/`qmcs`（本轮），未写 `abl*`/`xbl*`/`tz`/`keymaster`/`uefisecapp`。
> 设备基线：PD2337B / V2337A，OS4 `PD2337_A_14.0.18.7.W10.V000L1`，内核 `6.1.57-android14-11-maybe-dirty`，slot `_a`，`ro.boot.flash.locked=1`，verified boot green，adb serial `<serial>`。

## 1. 新增工具：`exp99491-stage`（99491 持久 uid0 命令守护进程）

### 1.1 为什么需要它

99491 的 `exp99491` / `exp99491-readonly` 都是"跑完即退"的短命进程：拿到 euid0 后只能做固定的动作（dump 分区 / 写 devinfo），然后退出。任何需要**多次** uid0 操作（读 frp、写 misc、写 qmcs、回读校验、再读日志）的工作都做不了——因为 shell 进程本身仍是 uid 2000，`exec` 一个新进程会把 euid 降回 2000（本轮实证，见 §1.3）。

### 1.2 设计

`third_party/hapt-99491/src/exp99491-stage.c`（由 `scripts/gen_stage_variant.py` 从 `exp99491-readonly.c` 派生）：

- 保留完整 KASLR 泄漏（wacom OOB）→ trace 抓 cred → euid oracle → **三处重叠写补 caps**（与 `exp.c` 相同，`cap_effective=0x5000e0005000e`，`cap_bnd=0xe`）→ fsuid=0；
- caps 通过后，子进程不再 exec，而是**在自身 uid0 cred 内**进入命令服务 `stage_serve()`：
  - 创建 **abstract Unix socket** `cve99491-stage2`，`adb forward tcp:24991 localabstract:cve99491-stage2` 后 PC 端可经 TCP 直连；
  - 循环 `accept()`，每个连接一个 `stage_session()`，解析请求行并回帧 `[u32 status][u32 len][payload]`；
  - 父进程（持 cred 的另一个进程）只 `waitpid`，不退出，exploit 进程整体常驻。
- 支持的请求：
  - `R` → 回 4 字节 euid（应恒为 0）
  - `F <path> <len>` → 读普通文件（循环读到 EOF，兼容 procfs/sysfs 短文件）
  - `O <dev> <off> <len>` → 块设备 `pread`
  - `W <path> <off> <len>` + 后续 len 字节 → 块设备 `pwrite` + fsync
  - `G <dev> <off> <len> <file>` → 块设备 → 普通文件（备份）
  - `P <file> <dev> <off>` → 普通文件 → 块设备（恢复/写入）
  - `X <sh -c line>` → fork+exec（注意：子进程 euid 会掉回 2000，见 §1.3，**不能依赖 X 做 root 操作**）
  - `U <path>` / `K <path> <mode>` / `Z <pid>`（uid0 发 SIGKILL）/ `Q`（退出守护进程）

### 1.3 实证：exec 后 euid 掉回 2000

在守护进程内执行 `X id`，输出 `uid=2000(shell)`、`CapEff=0`、`CapBnd=0xe`。说明 vivo 6.1 内核在 exec 路径上不保留补出来的 euid/caps（与此前 docs/17 §4.3 的记录一致）。因此所有 root 操作都必须在守护进程**进程内**完成（`O/W/G/P/F` 都是进程内实现，不依赖 exec）。

### 1.4 启动与稳定性

- 编译：NDK 27.3.13750724 `clang --target=aarch64-linux-android24`，`-fPIE -pie -O2`，产物 `out/exp99491-stage`。
- 启动：`scripts/stage.py launch` → push → 若 `getenforce != Permissive` 先跑 `exppoke --poke-zero-offset 0x244a5c0`（selinux_state）与 `0x22c31e7` ×3（vr.ko sys_exit tracepoint funcs）→ nohup 启动 → 轮询 `stage.log` 出现 `STAGE_READY`。
- 实测：每轮 euid oracle 第一次即命中（`cand 1/8 try 1 euid=0`），caps 一次到位。**注意：守护进程 euid0，shell 的 `pkill` 杀不掉它**（要杀必须用守护进程自己的 `Z <pid>`）。
- 关键坑：abstract socket 名字被旧进程占用时新实例 bind 失败会静默回退到 stdio；已通过换名（`cve99491-stage2`）解决。

## 2. 只读新取证（`device_dump/stage-20261215/`，均带 sha256）

| 分区 | 大小 | 说明 |
|---|---|---|
| `frp.bin` | 524,288 | 首次成功读取（之前因 `system:system 0600` + dump-only 无 capability 而 MISSING）。**非零仅 110 字节**：offset 0..39 是一段 40 字节的伪随机数据（`a2246e80fcfcbd392315f25d3b5af79725ce063b47a2db0c9399b6fba750a21c` + 8 字节 `901873` 附近），其余全 0；另有 3 处 ~10 字节碎片在 523312/523359/523381。无明文结构、无魔数。 |
| `misc.bin` | 1,048,576 | 开头为 ASCII `bootonce-bootloader`（offset 0..19），其余全 0。 |
| `devinfo.bin` | 4,096 | 与旧 dump 一致：magic `ANDROID-BOOT!`，`0x0d=00`、`0x0e=00`、`0x0f=01`、`0x90=00`、`0xca0=01`；sha `029ee32d…`。 |
| `secure.bin` | 10,485,760 | sha `e5b844cc…`；仍为全 0（与离线结论一致）。 |
| `qmcs.bin` | 31,457,280 | 旧状态：FAT16，根目录仅 `TEST.EFI`（2560 B，旧 BootNext 实验残留）；sha `290114d3…`。 |
| `uefivarstore.bin` | 524,288 | 含 `TestVar` / `Boot0001` / `BootNext`（旧实验残留），无 `BootOrder`/`BootCurrent`/`SetupMode`/`SecureBoot`/`SecurityFlag`；sha `4b4eefb9…`。 |
| `logfs.bin` | 8,388,608 | UEFI/ABL 启动日志（本轮最关键证据来源）。 |
| `logdump.bin` | 67,108,864 | 更长的历史启动日志（多次启动）。 |
| `xbl_sc_logs.bin` | 131,072 | XBL 日志（含 `Secure Boot: On`、`Boot Config @ 0x221c8600 = 0x00000001`、`Debug Policy: debug policy applied` 等）。 |

> 持久区 `persist`（100,663,296 B）本轮未完整拉取（守护进程单次读上限 64 MB）；不阻塞当前判断。

## 3. 启动日志实证（logfs / logdump / xbl_sc_logs）

### 3.1 ABL 锁态后端 = devinfo（关闭 docs/26/30 的"后端选路"悬念）

当前启动 logfs 反复出现：

```
{   3.499} VB: RWDeviceState: Succeed using devinfo!
{   3.503} VB: RWDeviceState: Succeed using devinfo!
```

即 `VerifiedBootDxe` 的 `RWDeviceState` 状态读取**实际走的是 devinfo 分区**（不是 RPMB）。`Succeed using rpmb!` 在日志中未出现。

推论（事实）：ABL 读到的解锁状态就来自 `devinfo` 分区内容；改 `devinfo[0x0d]/[0x0e]` 确实能改变 ABL 看到的状态——这解释了 11-30 写 devinfo 后设备立即报 `device is unlock,do not allow boot!`。但**票据仍是独立的 `secure` 分区 RSA 验签**（见 3.2），所以单改 devinfo 必被拒。

### 3.2 解锁鉴权失败分支（直接日志）

```
{   3.606} vivo GetSecureBootStatus:open, reg_val:0x30
{   3.608} Load Image secure total time: 0 ms
{   3.610} verify failed, do nothing in lock!
{   3.611} check_device_unlock_auth done
```

`verify failed, do nothing in lock!` 就是 `secure` 分区（全 0）RSA 验签失败的输出；"do nothing in lock" 说明**锁态下验签失败不阻止启动**（只记录），只有 devinfo 显示已解锁（`w19`）且验签失败（`w21`）同时成立才拒绝启动（对应静态分析 `0x78564`/`0x78568`）。

### 3.3 设备不是"工程/工厂授权"态

- 当前启动：`androidboot.device.authstate=no`、`em_authorized: 0`、`fuse_info=01010100`（cmdline 与 `vivo_get_fuse_info!` 日志）。
- 历史日志里有出厂阶段记录：`androidboot.device.authstate=engineering`、`em_authorized: 1`，但同一次启动的 `check_device_unlock_auth` 路径与当前**完全一致**（同样 `verify failed, do nothing in lock!`），且 `em_authorized` 是工厂 ADB/AT 授权（`vivo_atcmd_eslp0`），不是 Bootloader 授权。**没有工程模式后门**。

### 3.4 XBL 安全配置（xbl_sc_logs）

```
S - Secure Boot: On
S - Boot Config @ 0x221c8600 = 0x00000001
S - JTAG ID @ 0x221c8744 = 0x202270e1
B - 238174 - Debug Policy: processed
B - 238174 - Debug Policy: debug policy applied
```

`Debug Policy: applied` 与 `Secure Boot: On` 同时出现——debug policy 是否实际放宽了某些校验（如 UEFI Secure Boot 验证）仍待确认；`Boot Config` 位定义未查。

### 3.5 QcomBds 实际没有枚举/加载 qmcs 上的 EFI（本轮当前启动的观察）

当前 logfs 的 UEFI 驱动加载序列包含 `DiskIoDxe`、`PartitionDxe`、`Fat.efi`、`VariableDxe`、`QcomBds.efi`、`VerifiedBootDxe.efi`…… 但从 `BDS Entry` 到 `LinuxLoader.efi` 之间**没有任何** `Enumerating all boot options` / `Adding new boot/driver option` / `Booting option` 日志。LinuxLoader 由 `BDS Entry` 之后直接 `Load Image` 执行。

> 注意：这三条是 EDK2 DEBUG 级字符串，logfs 的 debug mask 可能过滤掉它们；"日志里没有" 只能算弱证据，最终判据仍是重启后查 `BootTestRan` 变量与 logfs 的完整内容（待 adb 授权后做）。

#### 3.5.1 QcomBds 静态控制流（本轮反汇编，PE base 0，`.text` 0x1000–0x1d000）

| RVA | 作用 |
|---|---|
| `0x2034` | BDS 主函数入口。`0x2170` 附近读 `AttemptUSBFirst` 等变量；`0x21dc` 调 `GetVariable("BootNext")`（UTF-16 @0x16b4a）；`0x21f0` 检查大小必须 2；`0x220c`/`0x2250` 删 `BootNext`、写 `BootCurrent`；`0x2268` 调 `0x2688`（加载 `Boot####`）；`0x22e4` 调 `0x27c4`，失败则 `0x2304` 打印 `[QcomBds] BootOrder failed` / `BootOrder not found`；成功则 `0x22f4` 调 `0x18c8` |
| `0x18c8` | 启动选项循环：`0x196c` 打印 `Booting option %d:(Boot%04X) "%s"`（字符串 @0x164b1）、`0x1954` 调 `0x493c` 检查可启动性、`0x19a4` 调 `0x2728` 比对 BootOrder |
| `0x1d68` | 调用 `0x1a50`（按 BootOrder 尝试已有项）→ 若返回非负（成功）则 `0x1dac` 调 `0x18c8` 枚举其余项；返回负值直接 `0x1dc8` 返回 |
| `0x1e18` | 默认启动应用路径：`0x1ef4` 调 `0x8590`（DT/热键检查，通常返回 0）→ `0x1f0c` 调 `0x6880`（读 `DefaultChargerApp` @0x17b21 → 读 `DefaultBDSBootApp` @0x17ae8 → `0x14c84` 加载 EFI）→ 成功则 `0x1f28` 启动 |
| `0x2320` / `0x2454` | 两处调用 `0x1d68`（都在 0x2034 主函数内） |

**结论（静态，中高置信）**：BDS 的正常启动路径会先处理 `BootNext`/`BootOrder`，再进入 `0x18c8` 的启动选项循环；`DefaultBDSBootApp`（LinuxLoader）是"默认启动应用"路径。qmcs 的 `\EFI\BOOT\BOOTAA64.EFI` 若被枚举为 `Boot####`，只可能出现在 `0x18c8` 循环里——是否真的枚举到取决于 BDS 是否扫描 FAT 卷（`Fat.efi` 已加载、`MountFatExt` 字符串在），需要重启后的运行时日志/变量来判定。

### 3.6 misc 的 bootonce 标记

```
{   3.533} Recovery command: 32 bootonce-bootloader
{   3.534} LoadRecoveryTestEntriesFromMisc: checking not in recovery test mode, skip to continue boot
{   3.580} Fastboot=0, Recovery:0, Survival:0, SilentBoot:0
```

ABL 读到 `bootonce-bootloader` 但判定"不在 recovery test mode"，继续正常启动。该标记是 12/14 遗留（docs/31 §6 提醒不要随意重启的原因）。

## 4. 本轮写入（已备份 + 回读校验）

| 项 | 内容 | 结果 |
|---|---|---|
| 备份 | `misc` / `qmcs` / `uefivarstore` / `devinfo` 在 PC 端 `device_dump/stage-20261215/` 与手机 `/data/local/tmp/stage-bak-*.img` 各一份（sha256 一致） | 完成 |
| `misc` 写入 | 清掉 offset 0..19 的 `bootonce-bootloader`，其余字节不变（sha `4f6df6cd…`） | 回读一致 |
| `qmcs` 写入 | 写入 `out/qmcs_efi_new.img`（FAT16，`EFI/BOOT/BOOTAA64.EFI`=2560 B 测试载荷，sha `6ce1c45a…`；原 sha `290114d3…`） | 回读一致 |
| 重启 | `adb reboot`，设备正常进入 Android（未进 fastboot） | 完成 |

### 4.1 重启后状态

- 设备正常进入 Android（USB 复合设备 + WPD + ADB 接口都在）。
- **但 adb 处于 `unauthorized`**：重启后 ADB 授权状态未保留，屏幕上应出现「允许 USB 调试吗？」弹窗，需用户手动点「允许」。
- 重启导致：临时 root 丢失（正常）、SELinux 回到 Enforcing、vr.ko 探针恢复——授权后需重新跑 `stage.py launch`（含 poke）才能继续。

## 5. 未决 / 待验证

1. 授权后立刻：重跑 `stage.py launch` → 拉 `logfs`/`logdump` → 查是否出现 `Enumerating all boot options` / `Adding new boot/driver option` / `Booting option`（判定 qmcs EFI 是否被枚举执行）。
2. 若未命中：结合 §3.5 的日志缺失，需要静态确认 QcomBds 是否在正常启动路径跳过枚举（`DefaultBDSBootApp` 分支优先）——这决定 qmcs 路线是否判死。
3. 若 qmcs 路线判死：P0-4（修 Boot0001 设备路径 Type 04 01 + 补 BootOrder/BootNext）成为下一优先；同时 `DefaultBDSBootApp` 变量本身是否可被 `uefivarstore` 影响也值得测。
4. `frp` 分区 40 字节随机数据 + 3 处碎片的语义未明（ABL 的 `IsAllowUnlock` 取记录末字节 bit0，但该记录来自变量/记录存储句柄而非该物理分区，见 docs/27）。
5. 持久化 root 方案尚未落地（依赖本轮 qmcs/BDS 行为结论）。

## 6. 可复核产物

- `out/exp99491-stage`（sha256 见编译记录）
- `scripts/gen_stage_variant.py`、`scripts/stage.py`
- `device_dump/stage-20261215/*.bin` + `sha256.txt`
- `out/misc-clearonce.img`、`out/qmcs_efi_new.img`
- `third_party/hapt-99491/src/exp99491-stage.c`

## 7. P0-4 离线准备（2026-12-15，等待 adb 授权期间）

- `scripts/make_bootnext_retest.py` 生成修正后的变量载荷：
  - `out/uefi_test/boot0001_fixed.bin`（92 B）：把设备路径节点 Type 从 `0x03` 改为 `0x04`（Media/HardDrive），偏移 22 的 `03 01 2a 00` → `04 01 2a 00`，其余字节不变；
  - `out/uefi_test/bootorder.bin` = `01 00`（uint16 1）、`out/uefi_test/bootnext.bin` = `01 00`（uint16 1）。
- 用 `vivo_unlock_NekoYuzu/src/varstore_fs.py set/pack` 在最新 `uefivarstore.bin`（含 TestVar/Boot0001/BootNext 旧残留）基础上替换 Boot0001、BootNext，并新增 BootOrder，产出 `out/uefi_test/uefivarstore.bootnext_fixed.img`（524,288 B，sha `30206450…`）；解包回读确认所有 bank 的 Boot0001 节点类型为 04 01、BootNext/BootOrder=0x0001。
- 待 adb 授权后执行：备份 uefivarstore → 写入 `uefivarstore.bootnext_fixed.img` → 回读 → 重启 → 查 `BootNext` 是否被删、`BootCurrent` 是否出现、`BootTestRan` 是否出现、logfs 是否出现 `Booting option`。
