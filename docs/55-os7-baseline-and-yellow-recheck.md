# 55 · OriginOS 7 (17.3.9.2) 基线与 yellow 路线复核

> 2026-12-19。设备：vivo X Fold3 Pro（PD2337B / V2337A），序列号 `<serial>`。
> 工作目标系统自本文件起改为 **OriginOS 7 `17.3.9.2`**。OS4/OS6 的全部产物已封存到 `archive/`，仅作历史参考。
> 本轮全部为**只读**操作：设备上只执行了 `dd if=分区 of=/data/local/tmp/...`，没有写入任何分区，没有重启。
> 分层：**事实**＝二进制/镜像可复核；**推断**＝有证据但不完整；**未知**＝需真机。

---

## 0. 结论

| # | 问题 | 结论 | 层级 |
|---|---|---|---|
| 1 | OS7 ABL 是否仍包含 custom key 机制？ | **是**。`avb_custom_key` 的写入、读取、公钥校验、受信表填充四条路径全部存在，结构与 OS6 逐函数同构。 | 事实 |
| 2 | 读取/校验链路是否加了锁态门？ | **否**。`is_unlocked`（`0x281d8`）在全镜像共 16 个调用点，**没有一个**位于 getter / `ValidateVbmetaPublicKey` / `ValidatePartitionPublicKey` 内。锁态门只在 fastboot 写入 handler（`0x70154`）。 | 事实 |
| 3 | 上次 RED 的 nbf 对齐校验是否仍在？ | **是**。descriptor 校验器在 `0x4d72c: tst x0,#7` 拒绝未对齐的 `num_bytes_following`。本次构建脚本已对所有 descriptor 强制 8 字节对齐并自检。 | 事实 |
| 4 | OS7 的 vbmeta 结构是否变化？ | **未变**。仍是 7 条 chain descriptor（boot/dtbo/init_boot/pvmfw/recovery/vbmeta_system/vendor_boot），顶层公钥仍是同一把 OEM key（`4bdf…`），flags=0。 | 事实 |
| 5 | yellow 路线在 OS7 上是否可行？ | **静态复核不可行（高置信，2026-12-19 修正）**：`ValidateVbmetaPublicKey 0x46f50`/`ValidatePartitionPublicKey 0x471dc` 只把 getter 当“devinfo 已初始化”布尔门，getter 返回的 custom key 指针/长度从未被读取；`OutIsTrusted` 只在 `memcmp(pk, 硬编码 OEM 公钥 0x938e0)==0` 时由 `0x48100` 置 1（`0x48100` 仅在 `0x47190`/`0x47434` 被调用）。custom-key 签名的顶层 vbmeta 会得到 `is_trusted=0` → `PUBLIC_KEY_REJECTED` → 锁态 RED。且 `flags=1 → veritymode=disabled` 被 vivoroot 门控（`0xba80c`，来自 secure/persist 首 0x400 的 vivoroot 签名），不由 vbmeta flags 驱动。详见 §8。 | 事实（静态）/ 推断（运行时） |
| 6 | 最终采用哪个构建方案？ | **方案 A**（空 descriptor + flags=1）；方案 B 已弃用（产物保留仅作参照，不上机）。见 §5.4。 | 决定（2026-12-19） |

---

## 1. 设备基线（事实）

| 项 | 值 |
|---|---|
| Build | `CP2A.260605.016 release-keys`，incremental `261119092126` |
| Android / SDK | 17 / 37 |
| 内核 | `6.1.172-android14-11-maybe-dirty` |
| 安全补丁 | 2026-11-01（system 与 vendor 相同） |
| 当前槽位 | `_a` |
| 启动状态 | `verifiedbootstate=green`、`flash.locked=1`、`vbmeta.device_state=locked`、`veritymode=enforcing` |
| SELinux | Enforcing |
| 临时 root | `/system/bin/su` → `uid=0 context=u:r:ksu:s0`（用户提供的稳定工具） |
| devinfo | magic `ANDROID-BOOT!`，`0x0d=0x0e=0`，`0x0f=1`，`0x90=1`；**无 custom key 残留** |

### 1.1 slot b 是完整的 OS6

升级只改写了 slot a。slot b 的全部启动链分区与 slot a 不同，其中 `vbmeta_b` 前 8192 B 的 SHA-256 `cd5148ff…` 与 OS6 官方 `vbmeta.img` 完全一致。

**推断**：slot b 保留了升级前的 OS6 系统。这是一个现成的 A/B 回退点——若 slot a 的实验导致无法启动，且 ABL 仍能做槽位回退（取决于 `slot-successful` / `slot-retryable` 标志），理论上可以回到 OS6。**但此推断未经验证**：上次 RED 时设备没有自动回退到 slot a，说明 vivo 的 A/B 回退策略可能被禁用或受 `slot-successful` 阻止。**不能把它当作已验证的恢复通道。**

---

## 2. 分区 dump

目录：`device_dump/os7-baseline-20261219/`，61 个分区 + `sha256.txt`，共 1.07 GB。设备端与 PC 端 SHA-256 逐文件比对，**61/61 一致**。

| 组 | 分区 |
|---|---|
| AVB 链 | `vbmeta_a/b`、`vbmeta_system_a/b`、`init_boot_a/b`、`boot_a/b`、`vendor_boot_a/b`、`dtbo_a/b`、`pvmfw_a/b`、`recovery_a/b` |
| 启动链固件 | `abl_a/b`、`xbl_a/b`、`xbl_config_a/b`、`uefi_a/b`、`uefisecapp_a/b`、`tz_a/b`、`hyp_a/b`、`keymaster_a/b`、`aop_a/b`、`aop_config_a/b`、`devcfg_a/b`、`shrm_a/b`、`qupfw_a/b`、`imagefv_a/b`、`featenabler_a/b` |
| 状态 | `devinfo`、`uefivarstore`、`misc`、`secure`、`frp`、`secdata`、`storsec`、`connsec`、`keystore`、`qmcs`、`persist` |
| 非启动链 | `vbmeta_oem_a/b`、`vbmeta_vgc_a/b` |

关键哈希：

| 分区 | SHA-256 |
|---|---|
| `abl_a` | `2a4a06d6c99a2b26b62d1ff8486ba8aa17528a763b7a4db478cfcc4676d647d3` |
| `vbmeta_a` | `e1552514f5cfe05ce058eafc8604a743c57ecf5539bace86765a06554d7e92ae` |
| `vbmeta_b` | `3b3bbe33ec3a31d7731e3e0e33c784614d89311174fe006f8d51936d178e2f68` |
| `init_boot_a` | `af5faa2547fcc414923a0f324ec4f198398ce5e2725ee483152666b0eb84bf80` |
| `boot_a` | `83fe6ae3c47c0382ada8d9d4d464c5cdcfcff6df6a278b1c0822272feafb7b27` |
| `devinfo` | `6bb408ee37b93e9e0a197e40150a8e71d86c9bc8ac69d1767d180094fe680743` |
| `uefivarstore` | `3c4d5a95d312bcc2c7f8187c35f5d192e22b4755a85a045c649516bb0f098168` |

---

## 3. OS7 ABL 复核（RVA，PE = `out/abl-os7/pe_fv0__48_lz_0__78_1c.efi`，806,912 B，SHA-256 `26956b57…`）

| 对象 | OS7 | OS6 | 说明 |
|---|---|---|---|
| `is_unlocked` | `0x281d8` | `0x1e94c` | 16 个调用点（OS6 为 15 个） |
| flash 锁态门 | `0x70154` → `b.eq 0x701b4` | `0x6bc98` → `0x6bcf8` | 失败串 `Flashing is not allowed in Lock State` @`0x82d18` |
| custom key 分支 | `0x70208`（L"avb_custom_key" @`0x925fc`） | `0x6bd54` | |
| 写入函数 | `0x28e64` | `0x1f46c` | `len ≤ 0x800`；写 devinfo 后落盘 |
| getter | `0x290b4` | `0x1f6c4` | devinfo 字段 `0xb89bc`（长度）/ `0xb89c0`（数据）；失败串 @`0x83330` |
| getter helper | `0x48178` | `0x46d34` | 调用者 `0x46fd0` / `0x47264` |
| `ValidateVbmetaPublicKey` | `0x46f50` | `0x45b0c` | **AvbOps+0x30**（+0x28 是 write_to_partition=0x46798）；表初始化函数入口 `0x47e58` |
| `ValidatePartitionPublicKey` | `0x471dc` | `0x45d98` | AvbOps+0x70 |
| OEM 公钥 memcmp | `0x470a0`–`0x470b4`（key @`0x938e0`） | `0x45c5c`–`0x45c70`（key @`0x8ddb0`） | 公钥 SHA-256 `4bdf…` 与 OS6/OS4 **相同** |
| descriptor 校验器 | `tst x0,#7` @`0x4d72c` | `0x4bc6c` | 错误串 @`0x7b4b9` |
| 受信表填充 | `0x40a4c`（表基址 `0xa0f50`，步长 `0x578`，`+0x460` 写 `ID: %02x…`；调用者 `0x40e70`/`0x42a78`） | `0x3fea4` | 与 vbmeta 公钥校验**无关**（校验回调只比较 OEM key） |
| veritymode 门控 | `0x4b7b0` 调 `0x44f04(&0xba80c)`（读 secure/persist 首 0x400 + 验 `vivoroot`，`0x44f88`）；`0x4ba2c` 读 `0xba80c` bit0 决定 `disabled`；`avb_append_options` 函数体**不读 vbmeta flags** | OS6 未复核 | **OS7 的 `flags=1/2` 不驱动 AOSP 行为**（被 vivoroot 门控）；本机 secure/persist 首 0x400 全 0 → 门控位为 0 |
| `check_device_unlock_auth` | `0x3cff8`；串 `device is unlock,do not allow boot!` @`0x80fe4`（唯一引用 `0x3d2cc`） | — | 该分支**只打日志后返回**（`0x3d2c8–0x3d2f8`），无重启/回退调用；带动作的是“有记录但验签失败”`0x3d130` 与 vtrust `0x3d258` → `0x3d270 bl 0x2692c(2)` |

**关键判断（2026-12-19 修正，取代旧文）**：`0x46fd0: bl 0x48178`——helper 不分配栈，getter 把“数据指针/长度”写入**调用者** `[sp+0x10]`/`[sp+0xc]`；`0x46f50` 与 `0x471dc` 全程**没有任何**对这两个槽的读取（对 `sp` 的相对访问只有 canary `[sp+0x18]`）。所以 `cbz x0, #0x47090` 是「getter 成功（devinfo 已初始化）」而非「无 custom key」；之后只比较 `pk_len==520 && memcmp(pk, OEM key@0x938e0,520)==0`。custom key 数据的唯一消费者是 `GetCertFingerPrint 0x3ff7c` → 受信表填充 `0x40a4c`，**不进入公钥信任判定**。**整条路径无 `is_unlocked` 仍然成立，但它信任的只有 OEM key。**

### 3.1 校验回调的精确语义（2026-12-19 复核）

- `ValidateVbmetaPublicKey 0x46f50` 被 `load_and_verify_vbmeta` 在 `0x49cc4 ldr x9,[x21,#0x30]` → `0x49ce0 blr x9` 调用；调用前 `0x49c74 strb wzr,[sp,#0x208]` 先把 `is_trusted` 清零，返回后 `0x49d4c ldrb w8,[sp,#0x208]; cbnz w8,#0x49a3c` 要求非 0。
- 回调里把 `is_trusted` 置 1 的只有 `0x48100`（`mov w8,#1; strb w8,[x20]`），而它的**全部调用点只有 `0x47190` 与 `0x47434`**，二者都是 `memcmp(pk, OEM_key)==0` 的相等分支（`0x470b4`/`0x47350` 的 `cbz` 目标）。
- `pk != OEM key` 路径：`0x480bc` 把 `is_trusted` 清 0、清空 user key 缓冲；返 `0`（IO OK）+ `is_trusted=0` → 调用方判为不受信任 → `AVB_SLOT_VERIFY_RESULT_ERROR_PUBLIC_KEY_REJECTED`（`0x49d44 mov w0,#2` 之后的错误码路径；锁态 `allow_verification_error=0` → RED）。
- AvbOps 表（初始化 `0x47e58`）：+0x18 read_from_partition=`0x45de0`，+0x28 write_to_partition=`0x46798`，**+0x30 validate_vbmeta_public_key=`0x46f50`**，+0x38 read_rollback=`0x47480`，+0x70 validate_public_key_for_partition=`0x471dc`。

### 3.2 结论与影响

- 方案 A/B 都用 custom key 签顶层 vbmeta → 在 OS7 上会被 `ValidateVbmetaPublicKey` 判为不受信任 → 锁态 RED。**当前构建不要上机。**
- 即使忽略上面这点，方案 A 的 `flags=1` 在 OS7 也不会让 `androidboot.veritymode=disabled`（vivoroot 门控、且 `avb_append_options` 不读 vbmeta flags）；而无 hashtree descriptor 时用户态 verity 仍 enforcing，可能无法挂载 system。方案 A 同时踩两个坑。
- 仍属静态结论（未上机）；但若上机测试，失败模式是 RED → 恢复只剩官方售后（slot b 未验证可回退）。因此**建议暂停 yellow 路线的上机实验**，先重新评估。

---

## 4. AVB 结构（事实）

### 4.1 顶层 `vbmeta_a`

alg=1（SHA256_RSA2048）、auth=320、aux=4928、flags=0、descriptor_size=4360、公钥 `4bdf…`。7 条 chain：

| # | 分区 | rollback loc | nbf |
|---|---|---|---|
| 1 | boot | 1 | 600 |
| 2 | dtbo | 4 | 600 |
| 3 | init_boot | 18 | 608 |
| 4 | pvmfw | 19 | 608 |
| 5 | recovery | 2 | 608 |
| 6 | vbmeta_system | 10 | 616 |
| 7 | vendor_boot | 11 | 608 |

与 OS6 逐字节对比：**descriptor 区域（4360 B）与公钥（520 B）完全相同**，flags 均为 0。差异只有 289 字节，分布在 `0x8a`（header 内）和认证块 `0x100–0x21f`（hash + 签名）——即 header 里某个未解析字段有变化导致 OEM 重新签名。**AVB 信任结构在 OS6 → OS7 之间没有变化。**

### 4.2 `init_boot_a`

header_version=4，`kernel_size=0`、`ramdisk_size=3,090,342`；footer `orig=3,096,576`，内嵌 vbmeta 1664 B（hash descriptor nbf=192，img_size=3,096,576，digest `0a4542ba…`）。

### 4.3 `boot_a`

`kernel_size=38,046,208`、`ramdisk_size=0`、header_version=4；footer `orig=38,051,840`，内嵌 vbmeta 1792 B。

---

## 5. 构建产物（`out/custom_key_route_os7/`）

脚本：`scripts/build_custom_key_route_os7.py`。密钥沿用 OS6 实验的 `custom_key_rsa2048.pem`（密钥与系统版本无关）。

| 文件 | 大小 | SHA-256 | 说明 |
|---|---|---|---|
| `avb_custom_key.bin` | 520 | `0cf876281ea7f7f1b73df33faf4b76ce1d59be878d0340551edfefe36a50bdfc` | 写入 devinfo 的公钥 blob |
| `vbmeta_A.img` | 8192 | `4f5aee596d0cd1a6062952d2e0d5c50c3ee60422ecdf49b8a153d3cadd746cf6` | **方案 A**：无 descriptor，flags=1，仅换公钥/签名 |
| `vbmeta_B.img` | 8192 | `8eda6cb7a0e383f5f4eedd584464897dcefb9e9f06437fcbb3589555de187e1f` | **方案 B（已弃用，仅保留参照）**：6 条 OEM chain 原样 + `init_boot` chain 公钥换 custom key，flags=0。2026-12-19 用户决定最终采用方案 A，B 不再上机 |
| `init_boot_patched_resigned.img` | 8,388,608 | `9774975456511346412034e018fcfcee573ea7b24e3786763d0040b06b9e80ad` | SukiSU 修补后用 custom key 重签内嵌 vbmeta |

> 方案 A 已确认为最终形态（2026-12-19 决定），方案 B 已弃用：手机上残留的旧版 `vbmeta_B.img`（`04a23b36…`）不再使用，无需再推送新 B。真正上机的是 `avb_custom_key.bin`、`vbmeta_A.img`、`init_boot_patched_resigned.img` 三个文件，手机上均为最新版（哈希一致）。

### 5.1 SukiSU 修补的实际改动（事实）

输入 `init_boot_a`（sha `af5faa25…`）→ 输出 `kernelsu_patched_20261219_023439.img`（sha `b4e04745…`）：

| 项 | stock | SukiSU 输出 |
|---|---|---|
| header[0:4096] 差异 | — | **3 字节**（仅 `ramdisk_size` 字段） |
| `ramdisk_size` | 3,090,342 | 3,682,897（+592,555，KernelSU LKM） |
| footer `orig` / `vbmeta_off` | 3,096,576 | 3,690,496 |
| 内嵌 vbmeta（1664 B） | OEM 签名，hash `img_size=3,096,576` | **逐字节与 stock 相同** |

SukiSU 不重签、不换 key，只把 OEM 内嵌 vbmeta 原样搬到新偏移。因此它自己产出的镜像在内嵌 OEM key 下 **hash 不匹配**（avbtool 实测 `does not match digest in descriptor`），这是预期行为，也是必须重签的原因。

### 5.2 重签只动了 vbmeta 区（事实）

对比 SukiSU 输出与 `init_boot_patched_resigned.img`：

- ramdisk `[0:3,690,496)` **逐字节相同**；vbmeta 之后的尾部 **逐字节相同**。
- 改动共 831 字节，**全部**落在 `[0x385100, 0x385657]` 即内嵌 vbmeta 区内。
- vbmeta 内部：header 不变；认证块（hash+签名）重写；公钥 520 B 换成 custom key；hash descriptor 只改 34 字节 = `image_size` 字段 2 字节（3096576→3690496）+ digest 32 字节，其余 190 字节（含 3 字节 padding）不变，nbf 保持 192。

### 5.3 独立二次验证（三种方法交叉）

| # | 方法 | 结果 |
|---|---|---|
| 1 | 构建脚本自检：nbf 8 字节对齐、RSA 签名自验、6 条 stock chain 与 stock 逐字节一致、`init_boot` chain 公钥 = custom key | 全部通过 |
| 2 | **AOSP `avbtool.py` + openssl**（`third_party/avb/`，LineageOS lineage-22.1）：`extract_public_key` 从 PEM 提取的公钥与 `avb_custom_key.bin` **逐字节相同**；`verify_image --key` 对 vbmeta_A / vbmeta_B / init_boot_patched_resigned 签名**全部通过**；init_boot 的 hash 对 3,690,496 字节 ramdisk **匹配**；avbtool 对 stock vbmeta_a 的解析（7 条 chain、OEM 公钥 sha1 `6de2f95b…`、flags=0）与自写解析器一致；avbtool `info_image` 显示修正版 vbmeta_B 的 `init_boot` chain 公钥 sha1 = `d1b92da2…`（custom），其余 6 条 = `6de2f95b…`（OEM） | 全部通过 |
| 3 | 纯 `struct` 独立重解析（不复用上述任何代码）：逐 descriptor 检查 nbf 对齐、字段长度（hash `116+pnl+sal+dl ≤ nbf`、chain `76+pnl+pkl ≤ nbf`）、descriptor 区不越界、不与公钥重叠、footer `vo==orig`、`vbmeta_size==256+auth+aux`、digest 重算 | 全部通过 |
| 4 | 链一致性检查：对 vbmeta_B 的 7 条 chain，逐一比较 chain descriptor 公钥 与 被链分区 vbmeta 内嵌公钥（boot/dtbo/pvmfw/recovery/vbmeta_system/vendor_boot 用 stock `*_a.img` 的 footer 内嵌 vbmeta，init_boot 用 `init_boot_patched_resigned.img`）；并核对 stock 6 个分区本身的 AVB 签名/hash（avbtool 在 stock 基线上已过，vbmeta_system 之后的 odm 属 super 内逻辑分区未提供而止） | **7/7 一致** |

**阴性对照**（确认验证器真的在检查，不是恒真）：stock `vbmeta_a` 用我们的 key 验签 → `Embedded public key does not match given key`；SukiSU 原始输出用我们的 key 验签 → 同样拒绝；SukiSU 原始输出用内嵌 OEM key 验 hash → `does not match digest`。三项都按预期失败。

### 5.4 两方案的用途

- **方案 A（已确认为最终形态）**：顶层无 descriptor + flags=1 + custom key 签名。ABL 只验顶层签名、不校验任何分区，`androidboot.veritymode=disabled`。既是「锁态是否采用 custom key」的最小探针，也作为最终形态保留——用户需要 root 后的可玩性（改 kernel/dtbo/recovery、system/vendor 改动持久、KSU 更新不用重签、可降级）。代价：失去 ABL 分区校验、dm-verity 关闭、rollback 失效。
- **方案 B（已弃用，仅保留产物参照）**：保留 OEM 7 条 chain 结构（6 条 OEM + `init_boot` 链到 custom key），flags=0，verity 正常。因依赖更多未验证路径（链上 custom key 接受）+ 每次修改都要重签 + 可玩性低，2026-12-19 用户决定不采用。

### 5.5 缺陷记录与修正（2026-12-19）

- **旧 vbmeta_B 缺陷**：sha `04a23b36…` 版本保留了全部 7 条 OEM chain descriptor 原样，但 `init_boot_patched_resigned.img` 的内嵌 vbmeta 已用 custom key 重签，导致 `init_boot` chain descriptor 公钥（OEM，sha1 `6de2f95b…`）与被链 vbmeta 公钥（custom，sha1 `d1b92da2…`）**不一致**。按 AOSP libavb `load_and_verify_vbmeta`（`avb_slot_verify.c`）：chain partition 有 `expected_public_key` 时对下级 vbmeta 公钥做 `avb_safe_memcmp`，不一致返回 `AVB_SLOT_VERIFY_RESULT_ERROR_PUBLIC_KEY_REJECTED`，锁态直接 RED。
- **修正**：`scripts/build_custom_key_route_os7.py` 的 `build_scheme_b()` 现在会把 `init_boot` chain descriptor 的 520 B 公钥替换为 `avb_custom_key.bin`（rollback location 18、nbf 608 不变），其余 6 条 chain 保持 OEM 原样，再重签顶层；重建后 `vbmeta_B.img` sha `8eda6cb7…`。`vbmeta_A.img` 与 `init_boot_patched_resigned.img` 重建后哈希不变（`4f5aee59…` / `97749754…`）。
- 方案 B 整体已于同日弃用（用户决定）；本修正产物保留作参照/历史记录，不影响方案 A 的上机。

---

## 6. 待办与未知

| # | 项 | 状态 |
|---|---|---|
| 1 | SukiSU 修补 init_boot → 拉回 → 重签 → 三重验证 | **已完成**（§5） |
| 2 | fastbootd 注入测试：`uefivarstore` GpuConfiguration 注入 `androidboot.flash.locked=0 verifiedbootstate=orange` | 待做。**OS7 上 `oem set-gpu-preemption` 只接受 0/1**（handler `0x721c0`，`0x72220c/0x722218`），不能用 fastboot oem 注入；只能用 root 直写 uefivarstore（`varstore_fs.py`，`--table-attrs 0x7`，value 90 B，recsize 144）→ 验证 fastbootd `unlocked:yes` → 之后必须在阶段 4 回锁前清理注入（恢复 `pre_uv.img` 或 `oem set-gpu-preemption 1`），否则 `ro.boot.verifiedbootstate` 被 orange 覆盖、无法观测 yellow |
| 3 | 锁态启动是否实际采用 custom key | **未知，只能上机** |
| 4 | `lock_vivo` 回锁后是否清 custom key | 静态推断不清（OS7 全镜像只有 getter `0x290c4` 引用 custom key 字段 `0xb89bc`，lock_vivo 路径无引用）；无真机回读证据 |
| 5 | slot b 能否作为回退通道 | 未知，**不要假设可以** |
| 6 | 阶段 3 key 回读 | **锁前无法回读**：解锁无票据窗口无 Android/root，fastbootd 无 adb/root shell。回读推迟到阶段 4 回锁进系统后：读 devinfo 分区偏移 `0x94`（u32 len）/`0x98`（520 B 数据），**不是** ABL 内存地址 `0xb89bc/0xb89c0`。这是对 docs/52 步骤 3 门禁的偏差，需用户确认豁免 |

---

## 7. 上机顺序（每步经用户确认）

1. SukiSU 修补 init_boot → 拉回 → 重签 → 校验（已完成）。
2. 阶段 1（fake fastbootd 注入测试，root 直写 uefivarstore；OS7 无 oem 注入路径）：写含 `androidboot.flash.locked=0 androidboot.verifiedbootstate=orange` 的 GpuConfiguration（value 90 B，recsize 144）→ 重启确认 `/proc/cmdline` 出现 token（注意此时 getprop 会显示 orange/flash.locked=0，是注入覆盖，不代表真实状态）→ `adb reboot fastboot` → fastbootd `getvar unlocked` = `yes` → `fastboot flash misc <misc.img, sha 0b6f5645…>` OKAY → `fastboot reboot`。任一失败 → 停止；用 `fastboot oem set-gpu-preemption 1`（OS7 合法）清 token。
3. **清理注入**：重新触发 root 后把 `device_dump/os7-pre-stage1-20261219/pre_uv.img`（sha 6e6396a8…）`dd` 回 uefivarstore，回读一致；重启确认无 token、`getprop` 恢复 green/locked。之后进入阶段 2。
4. 阶段 2：临时 root 写 `devinfo 0x0d=1 0x0e=1` 回读 → 重启进 ABL fastboot → 确认 `fastboot getvar unlocked=yes`（否则停止）。
5. 阶段 3：`fastboot flash avb_custom_key out/custom_key_route_os7/avb_custom_key.bin`。**锁前无回读通道**（fastbootd 无 adb/root，解锁窗口无 Android）；key 持久性回读推迟到阶段 4 之后（对 docs/52 步骤 3 的偏差，需用户确认）。
6. 阶段 4：`fastboot flash vbmeta_a out/custom_key_route_os7/vbmeta_A.img`（sha 4f5aee59…）、`fastboot flash init_boot_a out/custom_key_route_os7/init_boot_patched_resigned.img`（sha 97749754…）→ 确认注入已清理 → `fastboot vivo_bsp lock_vivo` → `fastboot getvar unlocked` 应为 `no`、`current-slot` 应为 `a` → `fastboot reboot`。观察 `ro.boot.verifiedbootstate=yellow`、`flash.locked=1`、`vbmeta.device_state=locked`、root 可用 → 成功；red → 停止（RED 后恢复只剩官方售后；slot b 未验证可回退）。
7. 阶段 5：root 读 devinfo 分区偏移 0x94/0x98 确认 len=520 且数据 == `avb_custom_key.bin`（验证 lock_vivo 未清 key）；回读 vbmeta_a 分区前 8192 B == vbmeta_A 且尾部全零（分区 sha 99397e23…）、init_boot_a 分区 sha == 97749754…；连续 3 次正常重启均 yellow+locked+root；确认 uefivarstore 干净；记录最终哈希。
