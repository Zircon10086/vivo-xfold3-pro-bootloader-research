# 23 · 项目进度总览与待办（2026-12-14 更新）

> **2026-12-19 归档**：全路线复核后，在 vivo X Fold3 Pro（OS7 17.3.9.2）上**判定跨正常重启持久 root 不可行**；yellow 路线静态判死（ABL 校验回调只信任硬编码 OEM 公钥），方向 1/3 也已关闭。本文为历史进度记录，最终结论与全部阻碍点见 `docs/58`。
> **2026-12-17 最终目标更新**：最终目标改为**跨正常重启保持的稳定 root 能力**；此前 orange 解锁路线判定为当前不可行，当前走 **Yellow** 路线。目标变更见 `docs/53`，当前 RED 核对见 `docs/51`，售后后的严格五步路线见 `docs/52`。设备在 vivo 售后，项目暂停。
> **2026-12-15 下午补记**：P0-3/P0-4 均未命中（见 `docs/33`）；测试 CVE-2026-24087 候选命令时无参数的 `oem set-gpu-preemption` 写入了空值 `GpuConfiguration`，导致 `msm_kgsl` 模块加载失败、GPU/EGL 崩溃循环；已用 `fastboot oem set-gpu-preemption 1` 修复并验证（见 `docs/34`）。当前 cmdline 带 `msm_kgsl.preempt_enable=1`。
> 手机已连接并完成一次只读临时提权/启动链转储；没有写入任何块设备。
> 设备当前保持 SELinux Permissive，后续不要随意重启（当前 `misc` 含 `bootonce-bootloader` 标记）。
> **最终目标（2026-12-17 修改）**：在本人 X Fold3 Pro 上实现**跨正常重启保持的稳定 root 能力**；此前 orange 解锁路线判定为当前不可行，当前通过 **Yellow** 路线实现。临时 root、单次启动或仅出现 Yellow 警告均不构成完成；定义见 `docs/00-charter.md`、`docs/53`。
> 分层约定：**事实**＝本机实测或本仓产物可复核；**推断**＝有证据但不完整；**传闻**＝外部提供者陈述，未在本机验证。

## 0. 一页速览

| 项 | 当前状态 |
|---|---|
| 目标 | 实现跨正常重启保持的稳定 root 能力；当前路线 Yellow（此前 orange 解锁路线判定当前不可行）；不是仅临时 root/单次启动（OS6 送修前；售后后 build 待确认） |
| 已判死路线 | efisp/GBL、无 custom key 的自签名 AVB（旧 TestA/B/C）、解锁+patched boot、patched ABL（见 docs/20、docs/45）；**Yellow/custom-key 路线尚未判死**（首次 RED 已发现 nbf 构建缺陷，见 docs/51），按 docs/52 重测 |
| 仍需跟进的代码线索 | ① CVE-2026-24085 的 `DisplayPanelConfiguration` 长度状态、24087 的 GPU Fastboot 路径、24091 的 panel handler 均有 OS4 静态匹配；② CVE-2026-24090 选择器匹配，但 `0x7a9c8` 下游对返回 0 走 fail-closed；③ Lenovo RPMB PoC 与本机 Keymaster/DeviceInfo 有结构线索，具体 API 处理函数及后端关联未验证；④ CVE-24089 暂无可核对补丁/handler 映射；⑤ `qmcs` / 修正后的 `BootNext` 与阶段 1/2/5。EFI 执行或状态标志变化都不等于解锁完成 |
| 当前首要动作 | 等待 vivo 售后返回；恢复后按 `docs/52` 从步骤 1（原厂启动环境 + 完整备份）开始；不执行下方历史 P0 待办 |
| 不可逆风险 | 写 `abl_a`（签名+无 A/B 回退+fastboot 在 ABL 内，等于砖） |
| 工作区 | 55 GB；37 GB 的 `rom/` 解包重复**待确认删除** |
| 代码/资产 | `docs/31`、`scripts/run-99491-readonly.ps1`、只读转储 `device_dump/readonly-20261214-1/`；锁态 / FRP / CVE / RPMB PoC 比对见 `docs/26`–`docs/30` |

## 1. 设备与基线（事实）

- 机型：vivo X Fold3 Pro（PD2337B / V2337A，SM8650 pineapple）。
- 系统：OriginOS 4 `PD2337_A_14.0.18.7.W10.V000L1`，内核 `6.1.57-android14-11-maybe-dirty`（出厂即 OS4，已用项目里的 OS4 全量包降级过一次）。
- 只存在 OS4 / OS5 两套；slot A = OS4 的 ABL（`b5beaf94…`），slot B = OS5 的 ABL（`6d98dcb4…`），**双槽都是 6.1**，没有更老版本可切。
- 提权手段：CVE-2026-99491（wacom HID UAF），**内核层 uid0**，可直接 open/read/write 块设备，重启丢失；需要先 SELinux permissive + 中和 vivo `vr.ko` 的 `sys_exit` 探针（见 docs/05）。

## 2. 已确证的事实（均可在本仓复核）

### 2.1 分区与镜像层

| 事实 | 证据 |
|---|---|
| GPT 共 72 项，**没有 `efisp` 分区**，也没有 `sec` 分区 | `out/gpt_sde.bin` 解析；`device_dump/index.txt` 52 项互证 |
| `secure` 分区 10,485,760 B，**逐字节全 0** | `device_dump/secure.img` 逐字节统计非零数 = 0 |
| `secdata` 不是票据容器：28,672 B，ELF 头 + `vivo kalama Root CA / Attestation CA` 证书链 | `device_dump/secdata.img` |
| GPT 的 bit60「只读」不阻止内核写入 | devinfo / uefivarstore 均已实测写成功 |
| 本机**没有** `avb_custom_key` 分区 | 72 项清单 |

### 2.2 启动链签名（这是压死 patched ABL 的那颗钉子）

| 镜像 | 容器 | 哈希段 | 段内 |
|---|---|---|---|
| `abl.img`（OS4/OS5 同构） | 伪 ELF32(EM_ARM) + ph2 | `@0x61000`，`0xf38` | `sha384(FV)` @`+0x150`；DER 证书 @`+0x218`/`+0x46b`/`+0x6dc` |
| `uefi.img` | ELF64 + ph2 | `@0x2f1000`，`0x15f8` | 3 张 DER；`vivo kalama Root CA` → `Attestation CA` → `vivo`（230711–212307） |
| `imagefv.img` | 伪 ELF32 + ph2 | `@0x3000`，`0xf38` | 同结构 |

- UEFI 固件里带完整验签栈字符串：`rsa`×34、`cert`×35、`X509`×4、`SCM`×175、`verify`×79。
- **ABL 不是 XBL 加载的，是 UEFI 固件按文本配置加载的**（`gz_root_18ccf8_0.bin` 内）：
  ```
  [ABL]  Type = elf_fv
         PartiGuid = "BD6928A1 4CE0 A038 4F3A 1495E3EDDFFB"   ← 正是 abl_a 的 type GUID
         SubsysID = 21   ImageLoadInfo = No   Unlock = Yes
  ```
  整份配置里 `[ABL]` **只有这一条**，绑的是 `abl_a` → **没有 A/B 回退**。
- **fastboot 是 ABL 自己实现的**（ABL 内 `fastboot`×49、`oem`×28、`unlock`×39、`boot-recovery`×3、`misc`×15）。所以 `abl_a` 一旦验签失败或结构损坏，连 fastboot 都没有；EDL 又需要签名 firehose（本项目没有）。

### 2.3 解锁鉴权

- 函数 `0xa8d60`：读 UTF-16 字符串 **`secure`**（`0xc9dba`，与 `emac`/`imagefv` 相邻，是一张分区名表）→ 分配 2048 B → 长度必须 `0x400` → `0x15950` RSA 验签（公钥名 `hedgehog`）。
- 调用点 `0x784c0`，`0x784c4: cbz w0`：**w0 == 0 才继续启动**；失败且 devinfo 显示已解锁则打印 `device is unlock,do not allow boot!`。
- 结论：票据 = vivo 私钥签的 `secure` 分区数据；本机该分区全 0 → 没票；且票不可伪造。

### 2.4 AVB / 解锁相关（阶段 4 静态结论）

- `vbmeta_a/b/system`：OEM `SHA256_RSA2048`，`flags=0`（校验开启），`avbtool 1.2.0/1.3.0`；描述符直段是厂商封装，读不出标准 AVB 标签。
- `vbmeta_oem`/`vbmeta_vgc`：`alg=0`（无签名）。
- ABL 内 `avb_custom_key`×4（`@0xb5713`）上下文：`IsAllowUnlock is %d`、`erasing avb_custom_key`、`fastboot check Signature fail` → 语义是「**允许解锁时擦除**自定义密钥」，与本需求（未锁时采信自定义密钥）方向相反。
- `IsAllowUnlock` 的日志读取点为 OS4 `0xa8954`（`ldr w2,[x19,#0x1e8]`，x19=0xf5000）；本轮已定位 OS4 写入点 `0xa8a44` 与 OS5 对应写入点 `0x69924`：两版均从名为 `frp` 的记录取末字节 bit 0。OS4 装载路径已追到变量/记录存储协议句柄，目标 GPT 中没有物理 `frp` 分区；实际后端及 bit 的官方业务语义仍未决，见 `docs/27`。锁态 helper 上游另见 `docs/26`。

### 2.5 UEFI / BDS

- QcomBds（`pe_root_56180_gz0_8_342528_8.efi`）含：`[QcomBds] Enumerating all boot options`、`Enumerating removable/non-removable/USB media boot options`、`Adding new boot/driver option Boot%04X`、`LoadFileFromVolume(Path: %s)`、`LoadFileFromPartition(Path: %s)`、`[MountFatExt] Failed to mount FAT file system`。
- **UTF-16 字符串 `BOOTAA64.EFI` ×2、`EFI\BOOT` ×2、`\EFI\` ×2**。
- `SetupMode` 消费点（`0x76d4` 起）：取不到变量时数据槽保持默认 1 → 按 setup 模式处理 → 打印 `SetupMode Variable does not exist. Will not enable Secure Boot` → **不启用 Secure Boot**。
- 但 `EfiHash2Protocol`（`@0x16fbb`）也在这个固件里，**它是否对每一次 `LoadImage` 都生效，尚未确认**。

## 3. 已判死的路线（附一句话理由）

| 路线 | 判定 | 理由 |
|---|---|---|
| efisp / GBL（NekoYuzu、gbl_root_canoe） | 死 | 本机**没有 `efisp` 分区**；ABL 里也没有 efisp/GBL 加载字符串 |
| avbroot 自签名 AVB | 死 | 无 `avb_custom_key` 分区；vbmeta 是 OEM 密钥且 `flags=0`；锁态 fastboot 直接 `Flashing is not allowed in Lock State` |
| 解锁 + patched boot | 死 | 票据在 `secure`，而本机 `secure` 全 0；票据 RSA 签名不可伪造 |
| root 直写 patched ABL | 死（且不可回退） | 三个启动链镜像都带 vivo 证书链；`[ABL]` 只有 `abl_a` 一条无回退；fastboot 在 ABL 内 |
| devinfo 两字节解锁 | 死（历史结论） | 6.1 ABL 增加了 RSA 解锁鉴权，见 docs/17 §6 |

## 4. 仍然活着的候选（这才是接下来要动的）

### A. `qmcs` 上的 `BOOTAA64.EFI`（成本最低，优先做）

**思路**：不碰任何签名组件，只在可写 FAT 卷 `qmcs`（30 MB，当前空）里放 `\EFI\BOOT\BOOTAA64.EFI`，看 QcomBds 是否枚举成启动项并执行。
**为什么可能成**：见 §2.5（枚举逻辑 + `BOOTAA64.EFI` 路径 + Secure Boot 默认关）。
**风险**：只改 `qmcs`；写坏不影响 Android 启动；可从 root dd 回备份。
**判据**：`logfs`/`logdump` 出现 `Adding new boot/driver option Boot####`（描述指向 `BOOTAA64.EFI`）或 `Booting option … "BOOTAA64…"`。
**已就绪**：`scripts/prepare_qmcs_efi.py` + `out/qmcs_efi.img`（30 MB FAT16，载荷 `test.efi`：设 `BootTestRan` 后返回 0，所以即使被启动 BDS 也会继续）。详见 [docs/22](22-qmcs-boot-efi.md)。

**目标边界**：命中该实验只能证明有关 BDS 行为；不能单独证明解锁鉴权绕过，也不能作为永久 Bootloader 解锁的完成证据。

### B. 变量库路线（`Boot####`/`BootNext`）——必须修掉上次的缺陷后重做

**上次为什么失败（docs/14）**：写入 `Boot0001` + `BootNext=0x0001` 后重启，`BootNext` 未被删除、`uefivarstore` 哈希不变、`BootTestRan` 不存在。
**新发现的测试缺陷**：`out/uefi_test/boot0001.bin` 的设备路径节点是
```
03 01 2a 00 | 17 00 00 00 | 2a c4 03 00 … | d0 85 24 4e …
↑Type=0x03(错的)          ↑PartitionNumber   ↑StartLBA
```
`Type=0x03` 是 **Messaging** 节点；这里的负载（`PartitionNumber` / `PartitionStart` / `PartitionSize` / 分区 GUID / GPT 签名类型）是 **Media/HardDrive 节点**，**Type 必须是 `0x04`**。也就是说：**即使当时 BDS 读到了 `BootNext`，也加载不了这个启动项**。上次实验能确认的是写入后该值重启仍存在、测试 EFI 未执行；不能由此证明 BDS 没读到变量或变量后端不是 `uefivarstore`。
**修正做法**：`03 01` → `04 01`，重算 `FilePathListLength`，同批写入 `BootOrder`（`00 01`）+ `BootNext`（`01 00`），文件放 `qmcs` 根目录 `\TEST.EFI`（与 `docs/14` 的设备路径匹配）。三个判定信号一起看：`BootNext` 是否被删 / `BootCurrent` 是否出现 / `qmcs` 与 `uefivarstore` 哈希是否变化。
**风险**：`uefivarstore`/`misc` 不参与 Android 启动，失败可从 root dd 回；但**别加 `BootOrder` 指向坏路径后不准备回退**。

**结论边界**：上次实验因设备路径节点类型错误而不完整；在修正复测之前，不能把该路线写成已证伪。即使观察到变量被消费，也仍需另行判断是否与 Bootloader 解锁状态有关。

### C. 阶段 1 / 2 / 5（都要设备或更深的静态工作）

- 阶段 1：`misc`/BCB 解析审计（ABL 里 `boot-recovery`@0xbb5f5、`misc`@0xb2de5；**字符串的引用点尚未定位成功**，adrp+add 追踪 0 命中，说明引用方式不同）。
- 阶段 2：`devinfo` 全字段枚举（已知 ABL 会**写** `0x0f`/`0x90` 默认值，说明 devinfo 由启动链自行初始化）。
- 阶段 5：UEFI 解析器内存破坏（配置解析器在 `pe_root_18ccf8_gz0_8_289590_18.efi`，键表 0x14780–0x147b1）。

### D. CVE-2026-24090：OS4 ABL 的 AVB2 选择器（新静态匹配）

OS4 ABL `0x76a74` 与公开 EDK2 补丁前的 `Is_VERIFIED_BOOT_2()` 行为一致：运行时检查 `vbmeta_a`，再回退检查 `vbmeta`。本机 GPT 当前含 `vbmeta_a` / `vbmeta_b`；选择器不检查 `vbmeta_b`。函数级比对与影响边界见 [`docs/28-cve-2026-24090-os4-abl-match.md`](28-cve-2026-24090-os4-abl-match.md)。

**判定边界**：这是 Verified Boot 路径的代码匹配；`0x7a9c8` 下游对返回 0 走错误返回，而不是在该函数中 fail-open。尚未验证目标设备改动 GPT 后的实际启动行为，也未证明它能绕过 ABL 的 `secure` RSA 解锁鉴权或使解锁状态跨重启保持。GPT 验证风险须单独评估。

### E. CVE-2026-24085/24087/24088/24089/24091/24092：OS4 ABL/UEFI 补丁映射

OS4 ABL 的 `DisplayPanelConfiguration` 读取函数（`0x37f10`）、`oem set-gpu-preemption`（`0xabb7c`）与 `oem select-display-panel`（`0xab700`）均有候选补丁前代码形态。它们是显示参数/启动参数输入线索，未证明与 `secure` RSA 解锁鉴权相连。CVE-24088 的 `efisp`/GBL 加载路径未在本机解包产物定位；24089 缺少可核对的具体修复函数；24092 的 display-op-mode handler 未定位。详见 [`docs/29`](29-cve-2026-24087-24088-24091-24092-os4-match.md)。

### F. Lenovo Qcom RPMB PoC：读写 handler 已静态匹配，设备端状态源未决

该项目固定源码快照里的 Keymaster `0x202/0x203` 命令在 OS4/OS5 本机 Keymaster handler 表中均有对应；OS4 handler 经 QSEE Storage KM partition handle 调 sector read/write，初始化受 RPMB enablement 检查门控。PoC 的 16-byte request ABI 与本机 handler 解析分支相符；DeviceInfo 字段 `ANDROID-BOOT!` / `+0x0d/+0x0e` 也与本机 `devinfo` 和 ABL `RWDeviceState` 偏移吻合。但 KM partition 与 ABL 实际状态后端是否为同一对象、运行时写策略仍未知。PoC 自身只声称支持 TB520FU，且依赖 EDL programmer、AOSP testkey recovery 和 `NO_AVB`；本机 `0x7a9c8` 路径对 VerifiedBoot selector 返回 0 fail-closed，ABL 又有独立 `secure` RSA auth 拒绝逻辑。详见 [`docs/30`](30-lenovo-qcom-rpmb-poc-os4-assessment.md)；下一步是设备回连后的只读状态源核对，不是移植其写入流程。

## 5. 厂商路线（`CP_INV_NONINV_DEBUG_FUSE`）与本机逐条对照

外部提供者的介绍（**传闻**，据称在 iQOO 16 / SM8975 / PD2606 上成立）：

1. debug 熔丝未烧断 → `VerifiedBootDxe` 认为设备不安全 → 从 `devinfo` 读解锁状态；
2. 同一熔丝影响 `uefisecapp` → UEFI 变量走 `uefivarstore` 而不是 RPMB；
3. 于是改 `Boot####` + `BootNext`，让 BDS 优先加载 `Preload.efi`；
4. `Preload.efi` 关 PMIC watchdog、保证下次仍优先自己，再找 `BDS.efi` 启动 → 得到持久化自定义 EFI 加载器 → 再 chainload patched LinuxLoader。

逐条对本机：

| 环节 | 本机观测 | 判定 |
|---|---|---|
| 变量后端 = `uefivarstore` | 旧测试中 `BootNext` 重启后仍存在、该分区哈希未变化；但测试路径有误，且分区镜像不等于运行时变量视图 | **未决**；不能据此确认或否定后端 |
| `Boot####`/`BootNext` 可用 | 旧测试设备路径 Type 写错，且变量可见性未确认 | 修正条件后复测；即使成功也只证明启动变量路径，不等于 Bootloader 解锁 |
| `efisp` 分区/Preload 落点 | **没有 `efisp` 分区**；解包产物中未找到 `efisp`、`Loading GBL app`、`GblPartition` 等直接加载标记；通用 `Preload`/`gbl` 子串不作为落点证据 | 未定位到本机对应加载路径 |
| 二进制可移植性 | 包里 `LinuxLoader.efi` 是 **SM8975/PD2606** 构建；`BDS.efi` 来自 canoe（SM8750） | 跨平台不可用 |
| `VerifiedBootDxe` 从 devinfo 读状态 | 本机 devinfo 读的是解锁标志（0x0d/0x0e），但**是否被 VerifiedBoot 采信**未验证 | 未知 |

**结论**：本机没有 `efisp` 分区是已确认的阻塞点；变量后端与 `BootNext` 可见性仍未决，旧实验不能作为已否定或已证实的依据。`qmcs` EFI 和变量库测试都是候选行为观察，单独命中不构成最终解锁证据。

## 6. 待办清单

### P0（设备回来后先只读/离线；写入项必须单独通过恢复能力闸门）

> P0-3/P0-4 包含分区写入与重启，不是只读项，也不保证可回退；设备到手后先完成只读采集，并重新核对备份与恢复前提。

| # | 事项 | 做法 | 判据 |
|---|---|---|---|
| P0-1 | 设备只读采集 | 已完成：99491 `--dump-only` 转储启动链、`devinfo`、`secure`、`qmcs`、`persist`、`misc`、`uefivarstore` 和 GPT | **verified**；见 `docs/31`、`device_dump/readonly-20261214-1/` |
| P0-2 | 追 `IsAllowUnlock` 来源（静态部分完成） | OS4/OS5 写入点已定位；OS4 `frp` 记录装载路径见 `docs/27`，锁态 helper 单独追踪见 `docs/26`；后续确认变量存储后端和 bit 的规范语义 | 已知 `frp` 是按名查找的记录而非 GPT 同名分区；实际后端、运行时值和厂商语义仍未证实 |
| P0-3 | `qmcs` EFI 实验 | `dump_restore.sh dump qmcs` → `dd` 写 `out/qmcs_efi.img` → 回读比对 → 重启 | 命中 `Adding new boot/driver option` 或 `Booting option … BOOTAA64` |
| P0-4 | 变量库路线重测 | 修 `03 01`→`04 01`、重算长度、写 `BootOrder`+`BootNext` | `BootNext` 被删 / `BootCurrent` 出现 / 分区哈希变化 |

### P1（P0 有结果后）

| # | 事项 | 说明 |
|---|---|---|
| P1-1 | 重排路线与验收点 | 依据 P0 的证据，筛选与“Bootloader 解锁状态改变”直接相关的候选；仅得到 EFI 执行或 root 不算完成 |
| P1-2 | 阶段 1（`misc`/BCB） | 旧计划候选；按最终目标重新评估相关性与优先级 |
| P1-3 | 阶段 2：`devinfo` 全字段 | 旧计划候选；已有鉴权结论需与最终验收目标区分 |
| P1-4 | 阶段 5：UEFI 解析器 | 旧计划候选；需先证明其与解锁状态的关联 |

### P2（整理类，随时可做）

| # | 事项 | 说明 |
|---|---|---|
| P2-1 | 37 GB `rom/` 解包重复删除 | `rom/payload.bin`(8.2G) + `rom/os4/payload.bin`(7.2G) + `rom/images/`(12G) + `rom/os4/images/`(10G)；保留两个全量 zip、`device_dump/`、`out/`、`third_party/`、`vivo_unlock_NekoYuzu/`。**已把启动链用得到的 22 个小镜像复制到 `out/images/os4|os5`（各 236 MB，`abl.img` 哈希已核对）**，删后仍可继续静态分析 |
| P2-2 | 清理 `out/` 的临时产物 | `os4-kallsyms.err`、`dump.sh`、`glk-devinfo-read.sh` 等是否保留待定 |
| P2-3 | 文档维护 | 新增结论继续按 `docs/2x-*` 编号；事实改动要回填 docs/14/17 的勘误 |

## 7. 纪律（不许破的线）

1. **只写** `misc` / `qmcs` / `persist` / `devinfo` / `uefivarstore`；**不写** `abl*` / `xbl*` / `tz` / `keymaster` / `uefisecapp`。
2. 每次写入前 `dd` 备份 + 记 sha256；写入后立即回读比对。
3. 一次只改一个变量；失败先恢复分区再重启，不要带着坏数据重启。
4. 恢复通道只有「Android 能起来 + 99491 能拿 uid0」这一条；fastboot 在锁态不可写，不能当救命绳。
5. 不用"绕过 health 判定强充/强写"这类投机手段（见记忆里 X Fold2 充电事故的教训口径）。

## 8. 恢复工作时的第一步

```
adb devices                     # 出现设备后
adb shell id                    # 确认 uid=0
sh /data/local/tmp/collect_boot_logs.sh
adb pull /data/local/tmp/bootlogs
```
然后按 P0-3（qmcs，风险最低）→ P0-4（变量库，修好路径）→ P0-2（离线可并行）的顺序推进。每一步的结果当场写进 `docs/2x-*`，不要只留在对话里。

---

## 9. 2026-12-15 晚间追加（第二轮：能力扩展与阻断收口）

本轮新增 5 份专题文档：`docs/35-variabledxe-backend-analysis.md`、`docs/36-qcombds-bootflow-analysis.md`、`docs/37-abl-fastboot-handler-eval.md`、`docs/38-abl-remaining-handlers.md`、`docs/39-record-store-analysis.md`；本轮总结见 **`docs/40-day2-capabilities-and-blockers.md`**。

### 9.1 本轮已证实

- 直接写 `uefivarstore` 中 `GpuConfiguration`（vendor GUID `882f8c2b…`，p2 的 b0/b1）可把任意 ≤255 字节片段拼入内核 cmdline；`oem set-gpu-preemption` / `oem set-hw-fence-value` 锁态可用但有 ~63 字节 fastboot 命令截断。
- 注入 `androidboot.flash.locked=0` 后，`ro.boot.flash.locked=0`；**userspace fastbootd 会认为设备解锁**（`unlocked: yes`）并允许 `fastboot flash` 物理分区（实测 `misc` OKAY）；不伪造时 fastbootd 为 `unlocked: no` 且报 `Download is not allowed on locked devices`。fastbootd 不支持 `flashing` 命令（`Unrecognized command`）。这是用户态误信 cmdline 属性，**不是** bootloader 真解锁。
- 从 ABL fastboot 执行 `fastboot reboot fastboot` 可进 fastbootd（实测）；若 Android 起不来，这是可用的回刷通道（未测硬件键进 fastboot）。
- 注入 `androidboot.veritymode=logging` 被 init 采纳（内核日志：`init: Init cannot set 'ro.boot.veritymode' to 'eio': Read-only property was already set`）；但 vivo 的 `dm_verity_fec_vivo` 会把被改数据块按 FEC 纠回原始内容（实测单字节/256B/4KB/118KB 全被纠正，读回仍为原始 PNG），故改 system 内容无效。
- BDS 标准变量走 TEE（QSEE TA `qcom.tz.uefisecapp`），uefivarstore 只是 ABL/XBL DataStore；`unlock`/`unlock2` 的 RSA 材料静态嵌在 ABL 镜像内（0xd9560 表，hedgehog/donuts/… 0x208B blob），不可经 uefivarstore/record 修改。
- ABL（abl_a，16MB 分区）由 UEFI PILDxe 经 `AuthAndReset` 认证加载（`hyp_a.img` 有 `qhee_hyp_client_pil_auth_continue`，`tz_a.img` 有 `Failed to authenticate`）；`[ABL] Unlock = Yes` 语义仍未解。patched abl_a 仍为**单向门**，本轮未做。
- `vivoroot`：ABL 0x8351c 从 secure/persist 记录读 0x400B、以 `donuts` 公钥验 `vivoroot` 签名并输出 flags（bit0 可放宽 AVB hash 不匹配等）；无有效 token。

### 9.2 对第 7 节纪律的更新（重要，不删旧条）

- 第 1 条仍有效：`abl*`/`xbl*`/`tz`/`keymaster`/`uefisecapp` 仍不写（认证失败无恢复，且 TZ 认证属硬件信任根）。
- **第 4 条已部分过时**：现在“锁态 fastboot 不可写”不成立——在 `androidboot.flash.locked=0` 伪造下，**userspace fastbootd 可刷物理分区**；且 ABL fastboot → `fastboot reboot fastboot` → fastbootd 是新的恢复通道（只要 ABL 完好）。但这是 Android 用户态，**不能**用来改 ABL 的真实锁态；`devinfo`/`secure`/`vbmeta` 等仍受真正的启动链校验。

### 9.3 当前阻断（下一会话起点）

1. 解锁票据：`secure` 全 0、无 hedgehog 私钥 → RSA-2048 票据不可伪造；
2. ABL 镜像认证：TZ/hyp `pil_auth`（fuse 级），写 patched abl_a 可能无 fastboot 可救；
3. signed vbmeta 链（链描述符包含 boot/init_boot/vendor_boot/recovery/dtbo/pvmfw/vbmeta_system）+ vivo FEC 还原数据篡改；
4. BDS 默认应用路径（DefaultBDSBootApp=LinuxLoader，FV 内）先于 BootNext，TEE 变量表不可从 Android 写；
5. QSEECom 直连 TA 受阻（`TZCom_getRootEnvObject ret=1`，clientEnv 拿不到）。

### 9.4 下一会话优先 P0

- P0-A：确认 `verify`/`vverify` 在 vivo init 的实现分支（是否用 `vbmeta_oem`/`vbmeta_vgc`，alg=0 无签名），以及 `load_vgc_extra_props` 是否能注入任意属性 → 可能成为持久 root 入口；
- P0-B：逆向 `dm_verity_fec_vivo` 的冗余布局，验证“数据+FEC 同改”是否可行；
- P0-C：查找 `vivoroot工具`/token 的真实来源与存储位置（`0x83628` 的记录后端）；
- P0-D：在 hyp/TZ 中追踪 `Unlock = Yes` 的消费者，判断“devinfo 解锁 → 跳过 ABL 认证”是否存在（有证据前绝不写 abl_a）。

### 10. 2026-12-15 晚间补充：oem.prop 实验导致**设备当前不能启动**（详见 docs/41）

**状态（19:40 前后）**：设备停在 **ABL fastboot**（slot a、`unlocked: no`、`is-userspace: no`）；Android 不能启动，`fastboot reboot` 后约 20–30 s 自动回 fastboot；fastbootd 可进但 locked，不能刷。`adb`/stage 不可用。**本轮任务因此阻断，需要人工恢复。**

- 做了什么：把 `oem_a`（super offset 9,906,413,568）前 2,265,088 B 改为修改版（`oem.prop` 注入 `ro.debuggable=1`/`ro.secure=0`，重算哈希树，root 改为 `807d8033…`），并把独立 `vbmeta_oem_a` 改为新 root（`out/oem_new.img`、`out/vbmeta_oem_a_new.img`）。只覆盖了 [0,0x229000)。
- 关键新发现：官方 `oem` 分区镜像 = **2,347,008 B (0x23D000)**（从 `update-full.zip` 的 `oem_zip` 内嵌 payload 解出，含 `oem` 与 `vbmeta_oem` 两分区），**镜像末尾 0x229000 处有 AVB footer（vbmeta_offset=0x229000、size=0x540）与 alg=1 RSA2048 签名的嵌入式 vbmeta**（root `02f7…`）。本次写入未覆盖到它，导致新哈希树 root 与未改的内嵌 vbmeta root 不一致 → 启动校验失败（推断，高置信）。独立无签名 `vbmeta_oem`（alg=0，带大量 property 描述符）不是唯一校验来源。→ **oem.prop 持久 root 路线被内嵌签名 vbmeta 阻断**。
- 连带：`uefivarstore` 的 `GpuConfiguration` 记录 recsize 被写成 94（非 4 对齐，原始 84），之后 ABL 所有 `oem set-gpu-preemption` 参数长度都返回 `Set GPU HW Preemption: : failed!`（`set-hw-fence-value` 仍 OKAY）；导致 cmdline 注入通道失效 → fastbootd 的 `GetDeviceLockStatus()`（读 `/proc/cmdline` 找 `androidboot.verifiedbootstate=orange`，AOSP 源码已核实）无法再伪造 → fastbootd locked。
- 恢复包（已落盘 `out/recovery/` + README）：
  - `oem_official_OS4.img`（2,347,008 B，sha256 `e4421721…fd041301`，前 0x229000 与 `out/oem_dump.bin` 一致）
  - `vbmeta_oem_a_device_original_64k.img`（65,536 B，sha256 `a772563e…b37080f25f`）
  - `vbmeta_oem_a_official_OS4_4k.img`（4,096 B，sha256 `4016341e…441bd432`）
  - `oem_zip_payload_OS4.bin`、`oem_prop_official_OS4.prop`。
- 恢复通道（均未成功执行）：① vivo Recovery 卡刷（官方：音量上+电源进 Fastboot Mode，音量下选 Recovery；需把 `update-full.zip` 放到内部存储或 OTG；Recovery/OTA 是否同时写 `oem_zip` 的 oem/vbmeta_oem 未验证；设备不能启动，放文件本身需要 Recovery 支持 OTG/联网）；② vivo 售后/分厂线刷（可确定恢复）；③ EDL 9008 + vivo 签名 firehose（无 firehose；锁态 `oem reboot-edl` 需 "chocolate" 验签被拒）。
- 恢复后待修：把 `GpuConfiguration` recsize 改回对齐（或回写 `device_dump/stage-20261215-4/uefivarstore.bin`）；检查/清理 `DisplayPanelOverride`（已用无参 `oem select-display-panel` 清过一次）。
- 下一会话起点：**先与用户确认恢复方式（Recovery 卡刷 / 售后 / 找 firehose）**；设备恢复 Android 后再继续解锁研究。P0-A（oem/vgc vbmeta 与 load_vgc_extra_props 分析）因上述发现需改写：独立无签名 vbmeta_oem/vgc 仍值得分析（property 描述符载体），但不能再假设它能控制 oem 数据校验。

### 11. 2026-12-15 晚离线补充：vverify 真身与「无锚定」嵌入式 vbmeta（详见 docs/42）

（设备仍在 ABL fastboot；本轮未再动设备。）

- 从 OS4 `system.img`（EROFS，压缩）用 erofs-tools 提取 `libfs_mgr.so` / `libfec.so`，静态确证 `vverify` 路径：`fs_mgr_mount_all` → `fs_mgr_setup_verity` → vivo libfec `fec_open` → `parse_vbmeta_from_footer`（读分区末尾 `AVBf` footer，加载 `vbmeta_offset=0x229000/vbmeta_size=0x540` 的**分区内嵌 vbmeta**）→ `avb_vbmeta_image_verify(vbmeta,size,NULL,NULL)` 仅检查返回码 `<2` → `parse_avb_image` 取 hashtree 描述符（root）。→ 本次失败原因是内嵌旧签名 vbmeta 的 root `02f7…` 与新树 root `807d…` 不匹配；**独立 `vbmeta_oem_a` 不在这条路径上**。
- **重要漏洞级发现**：该验证**没有公钥锚定**；libavb 对 `algorithm_type == NONE(0)` 返回 1（0x10B08）而调用方接受 `<2`；自签名 vbmeta（公钥在 vbmeta 内）也返回 0。即换成 **alg=0（无签名）内嵌 vbmeta** 且 root 匹配新树即可让修改后的 oem 通过校验。→ 持久 root 路线可行（需写权限；**未上机验证**）。已离线构建 `out/persistent_root_plan/oem_rooted_alg0vbmeta_OS4.img`（sha256 `20d91492…667b71fe1`，含 alg=0 vbmeta、aux=256 对齐 64）+ `vbmeta_embedded_alg0_OS4.bin`（1,344 B）+ 构建脚本 `scripts/build_oem_root_image.py` + `README.md`（含上机与回滚步骤）。
- 恢复后上机顺序（先做“自恢复保险”）：修 `uefivarstore` GpuConfiguration（回写 17:49 原始 dump 或对齐 recsize）→ `oem set-gpu-preemption 1 androidboot.verifiedbootstate=orange`（ABL 自算 recsize，59 字符 ≤63）→ 验证 fastbootd `unlocked: yes`（`GetDeviceLockStatus` 读 `/proc/cmdline`）→ 有临时 root 时写 `oem_rooted_alg0vbmeta_OS4.img` 到 super 偏移 9,906,413,568（oem_a extent = 4584 sectors = 0x23D000，下一 extent vgc_a 从 sector 19353048 开始）→ 重启验证 `ro.debuggable=1`/`ro.secure=0` 持久生效；失败则经 fastbootd 刷回官方 oem（`out/recovery/oem_official_OS4.img`）。
- 另一线索（待追）：独立 `vbmeta_oem`/`vbmeta_vgc`（alg=0，4 KiB）含 ~30 条 property 描述符（key 固定 `ro.oem.avbtool.test`，value 是 `key=value` 文本），与 `/oem/oem.prop` 内容对应；libfs_mgr 有 `GetAvbPropertyDescriptor`（0x8e6a0）与 `/oem`、`/vendor/vgc` 字符串，init 有 `load_vgc_extra_props`。是否由 init 早期无签名校验载入 → 另一个属性注入面（未确认）。
- 设备恢复仍被“无写通道”卡住；**需人工恢复**（Recovery 卡刷/售后/EDL）。**持久 root ≠ Bootloader 解锁**；`unlock_auth`/`secure` RSA 仍不可伪造。下一步 P0：恢复设备 → 做持久 root（可选，作为平台）→ 继续找可绕过 ABL `unlock_auth` 的路径。

### 12. 设备离线与 `unlock_vivo` 输入面（2026-12-15 19:34）

- **设备状态更新**：19:19 还在 ABL fastboot；19:31–19:34 检查 `fastboot devices` 为空、adb 空、PnP 无 `VID_18D1/05C6/2D95`（也无其它新 Android/Qualcomm 设备）→ 设备已不在 USB 上（疑似被取走或耗电关机）。未再对设备做任何操作。
- 新增离线分析 `docs/43-unlock-vivo-input-surface.md`（详见该文）：
  - fastboot dispatcher（0xa757c）handler 参数：`x0=参数串`、`x1=[0xf5218]`、`w2=*(u32*)0xf5200`；命令串在 0xa73c0 处被截断到 **≤64 字节**。`flash:` 证实 [0xf5200]=下载数据长度、[0xf5218]=数据指针（高度可信）。`download:` 的写者/数据缓冲地址仍在 USB 传输层、未定位。
  - `vivo_bsp unlock_vivo`（0xa8fc4）用固定缓冲 `0xf575a` + `w2` 作为 `size`；`0xa8c64` 只查 `size>0x200`（无上界）→ `0x831a4`。`0x831a4` 把 `len-0x200` 前缀 `memcpy` 到 sp+0x1e0（仅查 `len>0x200`，无上界），**存在潜在栈溢出**；但帧内 canary 在 sp+0x3e8、saved x30 在 sp+0x400（需 n>0x220），且 n≤0x208 只覆盖被 0x5ec3c 重写的 0x360 缓冲——需 canary 泄漏/绕过或找到其它可覆盖局部；**未上机验证**。
  - 第二段（0xa91a8）`memcpy(x19+0x400, 0xf575a, size)` 的 size 无上界，但位于第一道 RSA 之后（post-auth）；且 x19=0x21070(rec) 的返回值语义（长度 vs 缓冲）需重核。`0x21070`/协议记录长度也需重查。
  - 下一步（设备恢复/持久 root 后）：确认 [0xf5200]/0xf575a 是否可由 `download:` 数据阶段控制；核对 0x831a4 局部布局与 canary 可行性；再审 0x831a4 的 Hex 解码/预检/RSA 实现。
