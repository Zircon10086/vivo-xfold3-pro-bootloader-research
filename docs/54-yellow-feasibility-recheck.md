# 54 · Yellow 路线可行性核查（售后前离线复审，2026-12-18）

> **⚠️ 2026-12-19 修正（历史文档，勿作为当前结论）**：本文 §1.3 对 `ValidateVbmetaPublicKey` 的解读有误——`cbz x0` 分支是「getter 成功（devinfo 已初始化）」而非「无 custom key 走 OEM 默认」；两个公钥校验回调只比较硬编码 OEM 公钥，getter 返回的 custom key 数据从未被读取，`OutIsTrusted` 只在 OEM 公钥相等时置 1。另 OS6/OS7 的 `flags=1/2 → veritymode/跳过校验` 语义被 vivoroot 门控。结论以 docs/55 §3.1–§3.2、docs/57 为准。

> 目的：设备在售后期间，**只读、离线**重新核对 OS6 ABL 二进制与本地镜像，回答两个问题：
> ① 系统层面是否禁止 yellow（custom key）路线；② 上次 RED 的根因是否已锁定。
> 对象：`out/abl-os6/pe_fv0__48_lz_0__78_1c.efi`（SHA256 `8fc276af…`，本次重算一致）、`out/images/os6/`、`out/sukisu_patched_os6/`、`out/custom_key_route_os6/`。
> 方法：Python + capstone 直接反汇编，不依赖任何已有文档的地址；每条结论后附指令地址。
> 分层：**事实**＝二进制/镜像可复核；**推断**＝有证据但不完整；**未知**＝需真机。

---

## 0. 结论（先看这里）

| # | 问题 | 结论 | 层级 |
|---|---|---|---|
| 1 | 系统是否在代码层面禁止锁态使用 custom key？ | **否**。读取/校验链路（getter → ValidateVbmetaPublicKey → 密钥比较）中**没有任何 `is_unlocked` 调用**；锁态门只出现在 fastboot **写入** handler（`0x6bc98`）。 | 事实 |
| 2 | 上次 RED 是否由 yellow 机制被拒导致？ | **不能这样归因**。产物 `vbmeta_new.img` 的 `init_boot` hash descriptor `nbf=189` 未 8 字节对齐，ABL 在 `0x4bc6c` 用 `tst x0,#7` **必然拒绝**（错误串 `Descriptor size is not divisible by 8.`）。这是确定的构建缺陷，与 custom key 无关。 | 事实 |
| 3 | **上次实验还有一个此前未识别的结构性错误** | 实验把 `init_boot` 的 **chain descriptor 改成了 hash descriptor**。但 SukiSU 补丁后的 `init_boot` **原样保留 OEM 内嵌 vbmeta**（逐字节相同，已验证）。在 chain 结构下，ABL 校验的是内嵌 vbmeta → 其 hash 描述符 `img_size=2461696`，而补丁后 ramdisk 已变为 3055616 → **hash 必然不匹配**。上次用 hash 替代 chain 来绕开这一点，但这不是 yellow 机制的要求，而是把两个变量混在一起了。 | 事实 |
| 4 | 路线是否值得继续验证？ | ~~**值得**。代码层面无阻碍；真正需要真机证明的只剩一项：**写入 devinfo 的 custom key 在锁态启动时是否被 `ValidateVbmetaPublicKey` 实际采用**。~~ **（2026-12-19 修正：错。校验回调只信任硬编码 OEM 公钥，custom key 不参与信任判定 → 路线静态不可行，已暂停。见 docs/55 §3.1–§3.2）** | 已被推翻 |

**一句话**（2026-12-19 已修正）：~~yellow 路线在 OS6 ABL 代码里没有被禁止…~~ 旧解读作废——`ValidateVbmetaPublicKey` 的 `cbz x0` 是「getter 成功」而不是「无 custom key」；回调只比较硬编码 OEM 公钥。以 docs/55 §3.1–§3.2 为准。

---

## 1. 已核对的二进制事实（OS6 ABL RVA）

### 1.1 通用 descriptor 校验器（RED 的直接原因）

```
0x04bb48  通用 descriptor 校验器入口
0x04bc6c  tst   x0, #7            ; x0 = byteswap 后的 num_bytes_following
0x04bc78  b.eq  #0x4bca4          ; 对齐 → 成功
0x04bc7c  bl    #0x4c220          ; 不对齐 → 打印
          ...   x3=0x7aae2 ("Descriptor size is not divisible by 8.\n" @0x76c4e 经格式串)
0x04bc9c  mov   w0, wzr           ; 返回 0 = 失败
0x04bca4  mov   w0, #1            ; 返回 1 = 成功
```

调用链：`avb_slot_verify 0x47b18` → descriptor 循环 → hash 分支 `0x48648: bl 0x4c99c` → `0x4c9e0: bl 0x4bb48`。
**事实**：`init_boot` hash `nbf=189` 在此路径上必失败。

### 1.2 custom key 写入路径（需要解锁）

```
0x06bc98  bl    #0x1e94c          ; is_unlocked
0x06bc9c  tst   w0, #0xff
0x06bca0  b.eq  #0x6bcf8          ; 锁态 →
0x06bcf8  adrp  x0, #0x7e000 ; add #0x49  → "Flashing is not allowed in Lock State"
0x06bd54  adrp  x1, #0x8c000 ; add #0xb3c  → L"avb_custom_key"
0x06bdec  bl    #0x1f46c          ; 写入函数
0x1f46c:  bl 0x1fce4 (devinfo valid) ; cmp w1,#0x801 (len ≤ 0x800)
          ; x20=0xb1378+0x94=0xb140c(长度) / +0x98=0xb1410(数据)
          ; bl 0xbc6c(w0=1, x1=0xb1378, w2=0xcc8) 落盘
```

**事实**：写 custom key 必须解锁态；写入函数本身不查锁。

### 1.3 custom key 读取与校验路径（**不查锁**）

```
getter 0x1f6c4:
  0x1f6cc  bl 0x1fce4          ; devinfo valid
  0x1f6d4  adrp x8,#0xb1000 ; add #0x40c  → 0xb140c
  0x1f6e4  str x9,[x0]        ; *out_ptr = 0xb1410
  0x1f6ec  str w8,[x1]        ; *out_len = [0xb140c]
  失败: 0x1f734 → "GetUserKey DeviceInfo not initalized"

helper 0x46d34: x0=sp+0x10, x1=sp+0xc, tail-call getter

ValidateVbmetaPublicKey 0x45b0c（AvbOps+0x28）:
  0x45b8c  bl  0x46d34          ; 取 custom key
  0x45b90  cbz x0, #0x45c4c     ; 无 custom key → 走 OEM 默认
  ;; 有 custom key 时:
  0x45b94  mov x23, x0
  0x45b98  bl  0x1bf0           ; log enable
  ;; （后续为比较逻辑，见 §1.4）
  
OEM 默认路径 0x45c4c:
  0x45c50  cmp x19, #0x208      ; 公钥长度 == 520
  0x45c5c  mov w2, #0x208
  0x45c60  adrp x1,#0x8d000 ; add #0xdb0  → 硬编码 OEM 公钥
  0x45c6c  bl  0x1b814          ; memcmp(vbmeta_pk, OEM_pk, 520)
  0x45c70  cbz x0, #0x45d4c     ; 相等 → "Use OEM thing default!"
  0x45d84  adrp x1,#0x85000 ; add #0x1c1 → 该串
```

硬编码 OEM 公钥 `0x8ddb0`（520 B）本次重算 SHA256 = `4bdf3ccd984613cd7265bcccfa43755fb961db5e6e19c5686e5a7a4d2b594b87`，与 stock 顶层/7 条 chain/所有下级内嵌 vbmeta 的公钥**完全相同**。

**事实**：整条读取-校验链路没有 `bl 0x1e94c`（is_unlocked）。全镜像 `0x1e94c` 的 15 个调用点中，没有一个在 `0x45b0c`–`0x45d98` 或 `0x1f6c4` 内。

### 1.4 AvbOps 表（运行时构造，`0x46a1c`）

| 偏移 | 函数 | 作用 |
|---|---|---|
| +0x28 | `0x45b0c` ValidateVbmetaPublicKey | 顶层 vbmeta 公钥校验（读 custom key） |
| +0x48 | `0x46274` read_is_device_unlocked | 把锁态喂给 AVB（决定 green/yellow/orange） |
| +0x70 | `0x45d98` ValidatePartitionPublicKey | chain partition 公钥校验（同样读 custom key，`0x45e20`） |

**事实**：两个校验函数都没有静态 `bl` 调用者，因为它们经 AvbOps 函数指针被 libavb 回调——这是 AOSP 标准结构，不是被裁掉。

### 1.5 启动状态决策（YELLOW 的产生点）

```
0x3c1f8  mov w0,#0xa  ; bl 0x40280  → 取受信密钥槽 10
0x3c23c  → RED 串 "Your device is corrupt..."   (0x7e695)
0x3c2c0  mov w0,#1   ; bl 0x40280  → 槽 1
0x3c354  → YELLOW 串 "Your device has loaded a different operating system"  (0x8979b)
0x3c310  mov w0,wzr  ; 槽 0
0x3c390  mov w0,#2   ; 槽 2
```

受信密钥表 `0x9ac80 + idx*0x578`；填充函数 `0x3fea4` 对 `idx ∈ {2,3,10}`（`(1<<idx)&0x40c`）调用 `0x3f3d0` 计算 **custom key 的 SHA-256** 并以 `"ID: %02x…"` 十六进制写入 `+0x460`。
**事实**：custom key digest 进入受信表是启动流程的一部分，不依赖解锁态。
**推断**：此表用于设备状态判定（yellow/red 的指纹显示），`ValidateVbmetaPublicKey` 的实际比较走的是 §1.3 的直接 getter 路径。

---

## 2. 镜像核查（init_boot 补丁的实际改动）

| 项 | stock `init_boot.img` | SukiSU `init_boot_patched_184224.img` |
|---|---|---|
| 总大小 | 8,388,608 | 8,388,608 |
| header(4096) 差异字节 | — | **3 字节**（仅 `ramdisk_size` 字段） |
| ramdisk_size | 2,457,362 | 3,049,863（+592,501，KernelSU LKM） |
| footer `orig`/`vbmeta_off` | 2,461,696 | 3,055,616 |
| **内嵌 vbmeta（1664 B）** | OEM 签名，hash `img_size=2461696` | **逐字节与 stock 相同**（已比对） |
| 内嵌 vbmeta 公钥 | OEM `4bdf…` | OEM `4bdf…`（未改） |

**事实**：SukiSU 只改 ramdisk 并把 OEM 内嵌 vbmeta **原封不动搬到新偏移**。它不重签、不换 key。

**由此推出的关键结论（事实）**：
- 若顶层 vbmeta 保留 `init_boot` 的 **chain descriptor**（OEM 结构），ABL 会加载内嵌 vbmeta 并校验其 hash 描述符 → `img_size=2461696` ≠ 实际 ramdisk 终点 3055616，且 `SHA256(salt||data[0:2461696])` 也已变 → **hash 不匹配 → RED**。
- 所以上次把 chain 改成 hash 是**绕开这个不匹配的手段**，不是 yellow 的要求。但它引入了 nbf 缺陷，并且**同时改变了两个变量**（信任结构 + 顶层签名）。
- **正确做法**：保持 OEM 的 7 条 chain descriptor 不动，把 **`init_boot` 内嵌 vbmeta 用 custom key 重签并更新 hash 描述符**（`img_size=3055616`、新 salt/digest、公钥换 custom key）。这样顶层结构 100% OEM，只换签名者。`out/custom_key_route_os6/init_boot_patched_resigned.img` 已经做了这一步且内嵌 vbmeta 的 nbf=192 对齐正确——**这个产物是对的，错的是顶层 vbmeta**。

---

## 3. 对既有文档的修正

| 文档 | 原说法 | 修正 |
|---|---|---|
| docs/49、50 | 「自签 vbmeta 里要写 boot/init_boot hash 描述符」 | **不需要也不应该**。保留 chain，重签下级内嵌 vbmeta 即可。chain→hash 是多余的变量。 |
| docs/51 §5.2 | 「ValidateVbmetaPublicKey 比较 OEM key 后非 OEM 走 custom 分支，精确配合未知」 | 本次反汇编：无 custom key → `cbz x0 → 0x45c4c` 直接 memcmp OEM key；有 custom key → 先用 custom key。比较逻辑已可见，不再是未知。 |
| docs/48（OS4） | `0x11390` 恒返回 1 的桩是门 | OS6 对应结构不同（AvbOps 表直接回调），不要把 OS4 地址/桩函数结论套到 OS6。 |

---

## 4. 未知项（只能真机）

1. **锁态启动时 custom key 是否被实际采用**：代码路径存在且无锁态门，但没有 devinfo 回读、没有 logfs 证明 getter 返回非 NULL 后比较通过。这是 yellow 路线**唯一**剩余的核心未知。
2. `lock_vivo` 回锁后是否清 custom key：代码里 `lock_vivo` 范围内未见对 `0xb140c/0xb1410` 的引用（强推测不清），无回读证据。
3. `devinfo` 的 `0xb1370` valid 标志在正常 boot 后是否保持：getter 依赖它；无运行时证据。
4. 售后回来的 build 是否仍是 `16.2.18.6`：若变，ABL 地址与 vbmeta 结构需全部重算。

---

## 5. 对路线的最终判断

- **代码层面**：yellow（locked + custom key）路线在 OS6 ABL 中**未被禁止**；AOSP 的 custom key 机制在本机完整存在，且 vivo 没有在读取/校验路径上加锁态门。
- **上次 RED**：由我们自己构建的顶层 vbmeta 的 `init_boot` hash descriptor nbf=189 直接导致（确定），不需要用「vivo 判死 custom key」来解释。
- **下一步的最小变量实验**：见 §6，先做变量最少的方案 A。

---

## 6. flags 语义核对与两套构建方案（2026-12-18 补）

依据：AOSP libavb `avb_slot_verify.c` / `avb_cmdline.c`（LineageOS android_external_avb lineage-22.1，与 ABL 内嵌路径串 `edk2/QcomModulePkg/Library/avb/libavb/avb_slot_verify.c` 同源）。

### 6.1 flags 的真实作用（事实）

| bit | 名称 | 实际效果（源码） |
|---|---|---|
| 0 (=1) | `HASHTREE_DISABLED` | ① 跳过带 `USE_ONLY_IF_HASHTREE_NOT_DISABLED` 的 cmdline descriptor；② `avb_append_options` 把 `androidboot.veritymode` 设为 `disabled`。**不跳过 hash/chain descriptor 校验。** |
| 1 (=2) | `VERIFICATION_DISABLED` | `avb_slot_verify` 末尾：置位时**不调用** `avb_append_options`，cmdline 被替换为 `root=PARTUUID=$(ANDROID_SYSTEM_PARTUUID)`（无 system 分区则为空串）。descriptor 循环本身仍会跑，但 `avb_append_options` 里的全部选项丢失。 |

`avb_append_options` 负责生成：`androidboot.vbmeta.device`、`.avb_version`、`.device_state`、`.hash_alg`、`.size`、`.digest`、`.invalidate_on_error`、`androidboot.veritymode`。

**本机事实**：stock 顶层 vbmeta 与所有下级 vbmeta **均无 kernel_cmdline descriptor**（只有 chain/hash/property）；vendor_boot bootconfig 只有 8 个 `androidboot.*` 键（hardware/memcg/usbcontroller/load_modules_parallel/vendor.qspa/securebootkey/securebootkeyhash/securebootkeyver）。因此本机所有 `androidboot.vbmeta.*` 与 `androidboot.veritymode` **全部由 ABL 运行时生成**，ABL 内对应字符串 xref 在 `0x49df4`–`0x4a2f8`（即 `avb_append_options`）。

**推论**：flag=2 必然丢掉 `ro.boot.vbmeta.*`，影响 first-stage mount 与 metadata 加密；这是旧 TestB 失败的合理解释，与 yellow 机制无关。**flag=2 不可用。**

### 6.2 两套方案

| | 方案 A：空 descriptor + flags=1 | 方案 B：保留 7 条 chain + 重签 init_boot 内嵌 vbmeta |
|---|---|---|
| 顶层 descriptor | 无 | OEM 原样 |
| 顶层 flags | 1 | 0 |
| init_boot 内嵌 vbmeta | 不动 | 用 custom key 重签（现有 `init_boot_patched_resigned.img`） |
| ABL 层校验的分区 | 无 | 全部保留 |
| 依赖的未验证点 | 1：锁态接受 custom key | 2：上述 + `ValidatePartitionPublicKey` 接受 custom key |
| 产物复杂度 | 最低 | 中 |

方案 A 来自外部建议（Yuze Wu，2026-12-16），其逻辑「vbmeta 里不写分区信息自然也不会验证，没必要加 2」与源码一致：顶层无 descriptor 则无 hash/chain 可校验，flag=1 仅用于让用户态 `veritymode=disabled`。

**执行顺序**：A 先 B 后。A 是「锁态是否接受 custom key」的最干净探针；A 不过 B 必不过。A 通过后 B 的三个改动（加 chain、flags 1→0、换 init_boot）可逐一叠加验证。

### 6.3 密钥选择

「用 Android testkey」不影响机制：ABL 只比对 devinfo 内 520 B 公钥 blob 与 vbmeta 公钥是否一致。自生成 RSA2048 与 testkey 等价；testkey 的优势仅是公开可查、便于他人复现。本机已有 `custom_key_rsa2048.pem` / `avb_custom_key.bin`，无需更换。

### 6.4 回刷通道

方案 A 下 recovery 的 chain 已不在顶层，改 recovery 让 fastbootd 误判解锁在原理上可行；但优先使用已实测的 `uefivarstore` GpuConfiguration 注入（`androidboot.flash.locked=0 verifiedbootstate=orange`），不动分区。recovery 方案作为备用，不与首次实验叠加。
