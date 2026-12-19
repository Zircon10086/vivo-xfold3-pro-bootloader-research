# 20 · 离线可行性判定记录（OS4 / PD2337B / SM8650；旧目标）

> 2026-12-03 · 设备离线期间的全离线取证结论
> 目标设备：vivo X Fold3 Pro（PD2337B / V2337A，SM8650 pineapple）
> 基线：OriginOS 4 `PD2337_A_14.0.18.7.W10.V000L1`，内核 `6.1.57-android14-11-maybe-dirty`
> 本文原目标：持久化、重启不丢失的 root（路线 A：解锁 + patched boot；路线 B：不解锁 + avbroot 式自签名 AVB）
> 目标边界更新：当前最终目标是绕过 Bootloader 解锁鉴权并验证解锁状态跨正常重启保持，见 `docs/00-charter.md`。本文证据可复用，但本文的 root 路线结论不等同于对新目标的完整判定。

## 1. 结论摘要

| 路线 | 判定 | 依据（可复核） |
|---|---|---|
| efisp / GBL（NekoYuzu、gbl_root_canoe） | **判死** | 本机 GPT 72 项无 `efisp` 分区；ABL/LinuxLoader 内无 `efisp`/`GBL`/`.efi` 加载字符串 |
| B：不解锁 + avbroot 自签名 AVB | **判死** | GPT 无 `avb_custom_key` 分区；锁态 fastboot `flash`/`erase` 被拒；vbmeta 为 OEM RSA-2048、`flags=0`（校验开启） |
| A：patched boot（需先解锁） | **阻塞** | 解锁票据在 `secure` 分区、RSA 签名；本机 `secure` 全 0（无票据），不可伪造 |
| A'：从 root 直接写 patched ABL（绕过解锁） | **未决** | ABL 带 Qualcomm 哈希段；加载器为 UEFI 固件内的配置驱动；其验签是否强制执行尚未证明 |

一句话：**当前所有"不改签名代码"的路径都已判死；唯一还没被证伪的是"UEFI 加载器不校验 ABL 哈希段"这一可能**，它决定 A' 是可行实验还是一次性变砖。

## 2. 本轮新增的关键事实

1. **ABL 不是 XBL 加载的，是 UEFI 固件按配置加载的。**
   - XBL 的硬编码分区 GUID 表（文件 0xb7848–0xb7bf8 → VA 0x148ac2d4–0x148ac684）含 `uefi_a`、`abl_b`，**不含 `abl_a`**；
   - 而 `uefi.img`（及解包出的 `gz_root_18ccf8_0.bin`）内含文本配置，明确列出 `[ABL]` 条目。
2. **配置原文（`out/uefi_unpack/gz_root_18ccf8_0.bin`）：**
   ```
   [ABL]
   Type = elf_fv
   #PartiLabel = abl_a
   #PartiRootGuid =
   PartiGuid = "BD6928A1 4CE0 A038 4F3A 1495E3EDDFFB"
   SubsysID = 21
   ImageLoadInfo = No
   Unlock = Yes
   ```
   `PartiGuid` 与 GPT 中 `abl_a` 的 type GUID **完全一致**（`a12869bd e04c 38a0 4f3a 1495e3eddffb`），确认这就是 ABL 的加载条目。
3. **解析器定位：** `out/uefi_unpack/pe_root_18ccf8_gz0_8_289590_18.efi`（PE32+ AArch64，imagebase 0，`.text` VA 0x1000 size 0x17000）。
   - 键名表在 `.text` 内的字面量区：`Size`@0x14780、`ImageLoadInfo`@0x14785、`Yes`@0x14793、`No`@0x14797、`Unlock`@0x1479a、`OverrideElfAddr`@0x147a1、`ProxyGuid`@0x147b1；
   - 解析主循环 0x4ac0–0x4ce8：`strcmp`（`bl 0xb79c`）逐键比较，命中后跳到各自 handler；
   - 值处理：`Yes`→1、`No`→0，写入全局结构 `0x1d000` 的连续三字节：
     - `+0xc0` = ImageLoadInfo（0x4eac 置 1 / 0x4e30 置 0）
     - `+0xc1` = **Unlock**（0x4ed4 `strb w9,#1` / 0x4e68 置 0）
     - `+0xc2` = OverrideElfAddr（0x4ef0 置 1）
4. **启动管理器：** `out/uefi_unpack/pe_root_56180_gz0_8_342528_8.efi` 含 `DefaultBDSBootApp`（@0x17ae8），与 `uefi.img` @0x56aec 的配置文本 `DefaultBDSBootApp = "LinuxLoader"` 对应。
5. **ABL 镜像确实带 Qualcomm 哈希段**：`rom/os4/images/abl.img`（401,408 B）ph2 为 NULL 段，`off=0x61000 size=0xf38 flags=0x2000000`，其中在 `+0x150` 处含 `sha384(FV)`；同结构在 `uefi.img` 的 ph2（off 0x2f1000 size 0x15f8）复现。
6. **无哈希钉扎**：ABL 的 sha256/sha1/sha384 均未出现在 `xbl_a.img` / `xbl.img` / `xbl_config_a.img` 中。
7. **AVB 为 OEM 密钥且启用**：`vbmeta_a` 头（大端解析）alg=1（SHA256_RSA2048）、flags=0、auth=320、aux=4928、pk_off=0x1108、pk_size=520、`avbtool 1.2.0`。`vbmeta_oem_a`/`vbmeta_vgc_a` 为 alg=0（无签名）。

## 3. 事实 / 推断 / 未知

### 事实
- `secure` 分区 10,485,760 B，**逐字节全 0**（`device_dump/secure.img`）。
- `secdata` 不是票据容器：28,672 B，ELF 头 + `vivo kalama Root CA` / `Attestation CA` 证书链。
- 双槽 ABL 均为 6.1：slot A = OS4 包内 `abl.img`（sha256 `b5beaf94…`），slot B = OS5（`6d98dcb4…`）。
- GPT 属性 bit60（只读）不阻止内核写入：devinfo 与 uefivarstore 均已实测写入成功。
- ABL 解锁鉴权 `0xa8d60`：读 `secure` → 长度必须 0x400 → `0x15950` RSA 验签（公钥名 `hedgehog`）；调用点 `0x784c0`，`0x784c4: cbz w0` → w0==0 才继续启动。

### 推断（附可信度）
| 推断 | 可信度 | 依据 |
|---|---|---|
| `Unlock = Yes` 表示"设备处于解锁态时放宽该镜像的校验" | 中 | 该标志在配置中与 `ImageLoadInfo`、`OverrideElfAddr` 并列，语义上属于加载策略；但尚未读到消费者代码 |
| ABL 的哈希段由加载器（UEFI）验签 | 中高 | 镜像带完整哈希段+签名区；Qcom 工具链只在需要验签时生成 |
| 加载器验签失败会中止启动 | 中 | 与 retail 锁态设备的一般行为一致；未在代码中确认 |

### 未知（决定成败）
1. `0x1d000+0xc1` 的**读取者**在哪、如何使用（是否用来跳过验签）。
2. 加载器是否真的对 `elf_fv` 类型调用哈希段验签（该 PE 内无 `hash segment`/`Auth Metadata` 字符串，验签实现可能在别的驱动或 TZ）。
3. 验签失败的分支：进 EDL / 挂死 / 回 fastboot（决定实验的可回退性）。

## 4. 设备回连后的执行计划（先只读，再决定是否写入）

### P0（只读，零风险）
1. `adb shell` 下读取 `logfs` / `logdump` 分区（本机未 dump 过，GPT 里存在），检索 XBL/UEFI 的镜像加载与验签日志（关键字：`ABL`、`auth`、`hash`、`verify`、`fail`）。
2. 读 `abl_a`/`abl_b` 的块设备属性（`blockdev --getro`、`ls -l /dev/block/by-name/`）确认可写性（不写）。
3. 复核 `persist` 内容（文档 §09 记为"前 16 字节全 0"，需实测确认是否为空/是否被格式化过）。
4. 用 `cat /proc/cmdline`、`getprop ro.boot.*` 抓当前启动参数（`androidboot.device.authstate` 等），与 ABL 中的字符串对照。

### P1（离线比对，零风险）
5. 用设备侧 `uefi.img` 与本地 `rom/os4/images/uefi.img` 比对（哈希+配置文本），确认"配置驱动加载"结论对当前固件成立。

### P2（仅在 P0/P1 支持时才做，且必须先证明回退）
6. 若确认加载器验签可被 `Unlock`/配置绕过，或验签失败可回 fastboot：写 slot B 的 `abl`（保留 slot A 原样），用 `--set-active` 切换验证；失败则切回 A。
7. 若确认验签强制且失败即变砖：**不做写入**，转向"ABL/UEFI 漏洞"或"厂商票据"，并把结论写进本文。

### 禁止
- 直接写 `xbl` / `tz` / `keymaster` / `uefisecapp`；
- 在未证明回退通道前写 `abl_a`（当前槽）。

## 5. 需要同步修正的既有文档

| 文档 | 问题 | 修正 |
|---|---|---|
| `docs/17-full-session-record.md` §6.2 | 写作"读取 UTF-16 字符串 `sec`" | 实际是 `secure`（`0xc9dba` 起完整串），且是分区名 |
| `docs/13-harmless-write-test.md` | 记 `devinfo[0x90]=01` | 当前 dump 为 `00`，需以实测为准 |
| `docs/09-efisp-exploit-analysis.md` | 断言"熔丝未烧断、uefivarstore 在用" | 已被 `docs/16` 反证，需加废弃标注 |
| `docs/19-local-lab-and-forward-paths.md` | 未记录"无 efisp 分区""secure 全 0""无哈希钉扎" | 补入 |
| `docs/15-session-summary.md` §2.3 | "缺 SM8650 版 BDS" | 更根本的原因是没有 `efisp` 分区 |

## 6. 风险闸门：ABL 没有 A/B 回退，fastboot 也在 ABL 里

- 配置里 `[ABL]` 只有 **一条**，`PartiGuid` 是 **abl_a 的 type GUID**（`BD6928A1…`）；`abl_b` 的 type GUID（`D46C0377…`）在整份配置中不出现 → 加载路径只认 `abl_a`，**没有槽位回退**。
- ABL 自身字符串统计：`fastboot`×49、`oem`×28、`unlock`×39、`boot-recovery`×3、`misc`×15 → **fastboot 是 ABL 实现的**，不是一个独立的救援组件。
- 由此推论：一旦 `abl_a` 被换成验签不通过或结构损坏的镜像，启动链在 ABL 处断掉，**就没有 fastboot 可以用来回滚**；剩下的恢复通道只有 9008/EDL，而 EDL 需要签名 firehose（本项目没有）。
- 因此：
  1. 写 `abl_a`——包括"只改一个字符串"的良性变异——都是**单向门**；
  2. 在证明"验签不存在或可绕过"之前，不做任何 `abl_a` 写入；
  3. 唯一零风险的判定通道是**启动日志**（`logfs` / `logdump` / `xbl_sc_logs`）。

## 7. 设备回连后的执行清单（1–7 全部只读）

1. `adb devices` 确认在线；`adb shell id` 确认是否已拿到 uid0（99491 链路）。
2. 在 uid0 进程内执行 `scripts/collect_boot_logs.sh`，产物 `adb pull /data/local/tmp/bootlogs`。
3. 在 `keywords.txt` 中检索 `ABL` / `auth` / `hash` / `segment` / `verify` / `fail` / `unlock`：
   - 出现 ABL 验签或哈希校验记录 → 验签存在，写 ABL 判死，转漏洞路线；
   - 完全没有任何 ABL 校验记录、却有镜像加载记录 → 验签可能不存在，才进入写入实验设计。
4. `blockdev --getro /dev/block/by-name/abl_a`、`ls -l /dev/block/by-name/abl_a`（只读）。
5. `cat /proc/cmdline`、`getprop | grep -i boot`，记录 `androidboot.*`（含 `device.authstate`）。
6. `fastboot getvar current-slot`、`fastboot getvar unlocked`（只读，不写）。
7. 把 `abl_a` 读出来与 `device_dump/abl_a.img` 比对哈希，确认设备仍在 OS4 原版 ABL 上。

> 结论不变：**在拿到第 3 步证据之前，任何 ABL 写入都是不可回退操作。**

## 8. 决定性证据：启动链镜像带 vivo 证书链签名

| 镜像 | 容器 | 哈希段 | 段内内容 |
|---|---|---|---|
| `uefi.img` | ELF64 + ph2 | `@0x2f1000`，`0x15f8` | 6× DER（`30 82`）；主体 `vivo kalama Root CA` → `vivo kalama Attestation CA` → `vivo`，有效期 `230711–212307` |
| `abl.img`（OS4/OS5） | 伪 ELF32（EM_ARM）+ ph2 | `@0x61000`，`0xf38` | `sha384(FV)` @`+0x150`；DER 证书 @`+0x218`/`+0x46b`/`+0x6dc`；尾部 0xFF |
| `imagefv.img` | 伪 ELF32 + ph2 | `@0x3000`，`0xf38` | 同结构（同一套签名工具链） |

UEFI 固件（`out/uefi_unpack/gz_root_18ccf8_0.bin`）内含验签栈字符串：`rsa`×34、`cert`×35、`X509`×4、`SCM`×175、`verify`×79 —— "装载器根本不验签"这一可能性被显著削弱。

补充观察（ABL devinfo 例程，`0x4257c–0x426a8`）：先读 0xcc8 字节缓冲、`memcmp` 前 13 字节 `ANDROID-BOOT!`，随后在 `0x42744`/`0x4274c`、`0x42840` 处**写入** `devinfo[0x0f]`、`devinfo[0x90]` 的默认值 —— devinfo 由启动链自行初始化，不是 root 能用来关掉校验的开关。

## 9. 最终判定

| 路线 | 判定 |
|---|---|
| efisp / GBL | **判死** |
| avbroot 自签名 AVB | **判死** |
| 解锁 + patched boot | **判死**（无票据、`secure` 全 0、RSA 签名） |
| patched ABL（root 直写） | **判死（不可回退）** |

**按本文原先的持久化 root 目标，**当时归纳为只剩两类前提之一：① vivo 签发的解锁票据；② XBL/PBL/UEFI 层存在可代码执行的漏洞。该结论限定于旧目标，不代表当前 Bootloader 永久解锁目标已被判定。
