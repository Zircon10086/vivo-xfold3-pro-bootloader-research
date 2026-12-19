# 39 · GUID fe2555be 记录/存储协议、secure/frp/unlock2 来源与可写性静态分析

> 2026-12-15 · 仅离线静态分析（PE + Capstone + 已有 device_dump/docs）；**未连接手机/adb，未改源码或镜像，本轮唯一新增文件是本报告**。
> 对象：`out/abl-os4/pe_fv0__48_lz_0__78_1c.efi`（ABL，与 `out/LinuxLoader_pd2337_stock.efi` 字节一致，1,011,712 B）、`out/uefi_unpack/*.efi`（108 个 PE）、`device_dump/secure.img`、`device_dump/uefivarstore*.img`、docs/27、32、35、37。
> 方法：Python 3.14 + pefile + Capstone（AArch64）；GUID 字节检索、`.text` 内 adrp+add 交叉引用、字符串与 UTF-16 名称解析、关键函数逐段反汇编。RVA 均指 PE 内地址。

## 0. 结论摘要

1. **GUID `fe2555be-d716-4686-b9d0-79db5921b70d` 在 108 个 UEFI PE 中出现 21 次，仅 7 个模块有代码引用**（VariableDxe 等，均为同一个共享查找辅助函数里的 `HandleProtocol` + `interface+0x38` 名字比较）。**没有任何 UEFI 模块用该 GUID 调用 Install*Protocol**，实现者不在 `out/uefi_unpack` 内；从 ABL 侧看，该协议挂在 **BlockIo / SimpleFileSystem 句柄**上，接口 `+0x38` 是 UTF-16 名称、`+0x18` 是读取回调，同一条查找路径还被用于 **"vendor_boot_a"（GPT 分区名）、"usb_qti"、"frp"、"secure"**。**高置信推断：这是按名称定位存储分区/记录的对象协议，后端是块设备/分区（含 FS），不是 VariableDxe/TA 变量库，也不是 uefivarstore。** 提供者驱动不在本轮可分析的 PE 集合中（可能在 XBL 阶段或未解包 FV），**未知**。
2. **记录按来源分两类（重要纠偏）**：
   - `frp`、`secure`：经 `0xa5a88` 句柄表 + GUID 协议按名字取出（接口 `+0x38`），读取回调 `+0x18`，长度经 `0x21070`/`0xafdc8`（`secure` 要求 >0x3ff）；**不是 UEFI 变量**。
   - `unlock`、`unlock2`、`edl`、`vivoroot`：**根本不经 `0xa5a88`**，而是 ABL 镜像 `.data` 中 `0xd9560` 起的一张 **0x68 字节静态记录表**（如 `unlock2`@`0xd97b0`：name=`unlock2`、keySet=`hedgehog`、version=7、tag=`unlock0`、flag=0）；`0x83058` 查这张静态表，`0x831a4` 用其选择内置 RSA 公钥/验签策略。**不能通过 SetVariable、uefivarstore 或 fastboot 修改（只能改 abl 镜像本身）**。
   - `unlock2` 在 `0x831a4` 中不是"公钥/摘要数据记录"，而是**验签档位/策略名**：决定用哪一组静态公钥（别名 `hedgehog`，实际是 ABL `.data` 里 2048-bit RSA 公钥 blob，前 4 字节大端 0x800，总长 0x208）来校验 `secure` 分区提供的签名。
3. **可写路径**：现有已实证可写的 `uefivarstore`（ABL DataStore 变量）只喂给 ABL 的 `gRT->GetVariable` 消费链（GpuConfiguration/HwFence… → cmdline）；记录协议对象来自 BlockIo/SimpleFileSystem 句柄，**两者在静态链路上不相交**。fastboot handler 只写上述 SetVariable 变量，不写记录（docs/37）。设备 dump 的 `uefivarstore*.img` 中 `unlock/unlock2/secure/frp` 零命中（ASCII 与 UTF-16 均 0）。Android uid0 直接写 `secure` 分区/`frp` 分区块设备是否被 SELinux/权限允许，本轮未测（**未知**）；即使能写 `secure` 分区，它只是验签输入（seed_token 后 0x200 个十六进制字符的 0x100 字节签名），仍需 vivo 私钥签名才能通过 `0x831a4`。
4. **`0x831a4` 算法/格式（静态可见）**：入参 = `前缀(seed_token)` + `0x200` ASCII 十六进制字符 → 解码为 `0x100` 字节签名；摘要通过 EFI Hash2 协议（GUID `55b1d734-c5e1-49db-9647-b16afb0e305b`，`+0x10/+0x18/+0x20` = HashInit/Update/Final）计算；`0x83788` 做 RSA 公钥验签：密钥 blob 前 4 字节大端为模数位数，仅接受 `0x800/0x1000/0x2000`（2048/4096/8192 bit），且 blob 长度必须等于 `bits/4 + 8`；`hedgehog`/`lollipop`/`kangaroo` 三把静态密钥实测均为 2048-bit（0x208 B blob，位于 `0xd8f48`/`0xd9150`/`0xd9358`）。填充方式与 Hash2 选用的哈希算法 ID 未逐行还原（**未知**；形态是 RSA 签名验证 + 先算摘要 + 比较）。
5. **可构造性**：改 `unlock2`/`secure` 记录或改 `secure` 分区内容，**单独都不足以**构造通过验证；需要同时满足：改写 ABL 镜像（`unlock2` 策略/公钥）并通过其加载方信任校验，或拿到 `hedgehog` 对应私钥 / 找到 RSA 实现缺陷，且能提供与 `seed_token` 匹配的签名；`secure` 分区全 0（设备 dump 实测 10,485,760 B 全零）使锁态下 `w21≠0`，锁态错误被忽略继续启动，解锁态则拒绝启动（docs/32、37）。

---

## 1. 谁实现 GUID `fe2555be…`，接口结构与后端

### 1.1 UEFI（out/uefi_unpack，108 个 PE）内的事实

GUID 字节（LE：`be 55 25 fe 16 d7 86 46 b9 d0 79 db 59 21 b7 0d`）检索结果：

- **21 个 PE 含该 16 字节常量**（全部是 `.data` 内 GUID 表项，且无 Install*Protocol 引用）：
  `116d08_8`、`15fea8_8`、`18ff90_0`、`213388_8`、`289590_18`、`2c6688_18`、`2d26d0_8`、`30a828_8`、`314870_8`、`427f0_dc`、`5c11d0_c`、`7aab0_28`、`a1b50_a8`（18ccf8 根）；`2410f0_0`、`26f1d8_8`、`30668_8`、`342528_8`、`37e560_c`、`78830_0`、`9d8f0_0`、`c3a18_8`（56180 根）。
- **仅 7 个 PE 的 `.text` 有 adrp+add 指向该 GUID**，且都处在**同一个"按协议句柄 + 接口 +0x38 名字匹配"的共享辅助函数**（由 Qualcomm 公共库编译进各驱动）中：

| 模块（PDB 名） | PE 文件 | GUID RVA | 代码引用 RVA |
|---|---|---|---|
| VariableDxe | `pe_root_56180_gz0_8_c3a18_8.efi` | 0xd208 | 0x61b0（函数 0x5e50 内） |
| VerifiedBootDxe | `pe_root_56180_gz0_8_78830_0.efi` | 0xd158 | 0x4974 |
| TzDxeLA | `pe_root_56180_gz0_8_9d8f0_0.efi` | 0xe1d8 | 0x4c18 |
| ChargerExDxe | `pe_root_18ccf8_gz0_8_116d08_8.efi` | 0x9128 | 0x316c |
| vivoVibratorDxe | `pe_root_18ccf8_gz0_8_30a828_8.efi` | 0x80f8 | 0x27f4 |
| UsbMsdDxe | `pe_root_18ccf8_gz0_8_213388_8.efi` | 0xd198 | 0x20a4 / 0x55f0 / 0x588c |
| PartitionDxe | `pe_root_56180_gz0_8_2410f0_0.efi` | 0xb0d8 | 0x199c / 0x1a14 / 0x2864 / 0x28bc |

- 该辅助函数行为（以 VariableDxe 0x61a0–0x61d4 为例）：
  - `ldr x8,[x8,#0x98]` → `BS->HandleProtocol`；`ldr x0,[handles,index]`；`x1=&GUID(fe2555be…)`；`blr x8`；
  - 成功则 `ldr x8,[sp+0x30]`（接口指针）、`add x0,x8,#0x38`、`ldr x1,[arg+0x18]`（待比较名字）、`bl 0x7058`（字符串比较）。**接口 `+0x38` = 名称字符串**，与 ABL 的 `0xa5a88` 完全同形。
- 其余 14 个含字节模块没有代码 adrp+add 引用（仅在数据段；可能是常量表/未引用项，未逐个排除间接引用）。
- **未在 108 个 PE 中找到任何以该 GUID 调用 InstallProtocolInterface / InstallMultipleProtocolInterfaces 的位置**（也无 8 字节指针常量引用）。结论：**实现者不在 `out/uefi_unpack`**。`uefi.img`/`xbl.img`/`abl.img` 原始镜像中无明文 GUID（压缩/封装）；`xbl_a.img` 7 MB 内亦无明文 GUID。提供者可能在 XBL 阶段已加载的驱动或未解包的 FV，**未验证**。

### 1.2 ABL 侧：句柄表来源与查找（事实）

- **GUID 常量**：`0xd46a0` = `fe2555be-d716-4686-b9d0-79db5921b70d`；`HandleProtocol` 包装在 `0xafe58`（取 `[0xd9000+0xcf8]+0x98`）。
- **句柄表基址 `0xde000+0x268`**（8 块 × 0xc08；每块 `+0xc00` 为计数，上限 0x80；条目 0x18 字节：`+0x00` handle、`+0x08` 关联对象/记录指针）。
- **表由 `0x136d0` 填充**：其内部在 `0x1377c–0x137d0` 调用 `gBS+0x138`（LocateHandleBuffer，SearchType=2 ByProtocol），协议 GUID 按标志位二选一：`0xd4630` = `964e5b21-6459-11d2-8e39-00a0c969723b`（BlockIo）或 `0xd4650` = `964e5b22-6459-11d2-8e39-00a0c969723b`（SimpleFileSystem）。即 **ABL 取的是"所有块设备/文件系统句柄"**，再逐个 `HandleProtocol(handle, fe2555be…)` 过滤。表初始化见 `0x22dfc`/`0x22e8c`（分配 0x6040 字节、置计数 0x80）。
- **`0xa5a88`（名字查找）流程**：双循环遍历表（外层 8 块、内层 24 字节条目）→ `0xafe58` HandleProtocol(GUID) → `0x1d64(requested_utf16, [iface+0x38])` → 命中后返回 `[entry+8]`（记录句柄/对象）与 `[entry+0]`（设备/句柄）。`0x5e808` 是它的另一份同形拷贝（同样 GUID + `iface+0x38` 比较）。
- **`0xa5a88` 调用点及其中可解析的 UTF-16 名字**：

| 调用点 | 名字 RVA | 字符串 |
|---|---|---|
| `0xa890c` | 0xc90ae8 | `frp`（`0xa88f8` 把 UTF-16 名 `frp` 传入） |
| `0xa8d8c`、`0xa9144` | 0xc9dba | `secure` |
| `0x671b0` | 0xc99a0 | `usb_qti` |
| `0xad65c` | 0xc9a5e | `vendor_boot_a` |
| `0x5cac`、`0xa8088`、`0xa815c`、`0xa9eec`、`0xaa2c4`、`0xab21c` | 运行期拼装（栈缓冲/参数） | 动态 |

  - `vendor_boot_a` 是标准 GPT 分区名；`usb_qti`、`frp`、`secure` 也是分区/存储标签命名风格，且设备上确有 `/dev/block/by-name/frp` 与 `secure` 分区。`0xa5a88` 的句柄来源又是 BlockIo/SimpleFileSystem 句柄。
  - 因此最合理的解释（**推断，高置信**）：该协议是"按名称给出存储分区/记录对象"的接口，`+0x38`=名称（UTF-16）、`+0x18`=读取回调、长度由 `0x21070`（`0xafdc8` 为包装）取得；`frp`/`secure` 是**分区/块设备侧对象**，不是 UEFI 变量，也不是 `uefivarstore` 变量。
  - **未确认**：提供者驱动身份、协议安装时机、`usb_qti` 是否也是 GPT 分区名、`0x21070` 返回值是否等于分区长度（docs/27、32 显示 `frp` 分区前 40 字节为随机数据，而记录长度取法未与分区大小核对上）。设备侧 `frp` 分区是否就是 ABL 读到的 `frp` 记录，仍**未证明**。

---

## 2. 各记录的真实来源与读取链

### 2.1 `unlock` / `unlock2` / `edl` 是 ABL `.data` 的静态表（事实）

ABL `.data`（RVA=文件偏移，0xd5000 起）`0xd9560` 有 0x68 字节步长的静态记录表，`0x83058(name,&p1,&p2)` 在此表按名字查找（循环上限 0x388、步长 0x68；找到后再循环步长 0x38 的子表）。单条记录布局（由 `unlock2` 等条目实测）：

```
+0x00 char name[0x20]      (ASCII)
+0x20 char keySet/alias[0x20] (ASCII)
+0x40 u32  version
+0x44 char tag[0x20]       (ASCII)
+0x64 u32  flag
```

| 条目 RVA | name | alias | version | tag | flag |
|---|---|---|---|---|---|
| 0xd96e0 | `edl` | `chocolate` | 7 | `edl0` | 1 |
| 0xd9748 | `unlock` | `hedgehog` | 7 | `unlock0` | 1 |
| 0xd97b0 | `unlock2` | `hedgehog` | 7 | `unlock0` | 0 |
| 0xd9818 | `vivoroot` | `donuts` | - | `vivoroot0` | - |

- `0x83058` 只有两个调用者：`0x82d10`（seed_token 生成，传 `"unlock"`@0xc909e）与 `0x831a4`（验签器，第一个参数即 `unlock2`/`unlock`/`edl` 名）。**它们都不走 `0xa5a88`**。docs/37 §3.3 中"0x831a4 先 0x83058(name) 查记录（unlock2/unlock/edl）"的"记录"应理解为这张**静态验签策略表**，不是可变记录存储。
- `0x82d10("unlock", buf, 0x200)` 组 seed_token 时：`&key=` 后接的是 `[p1+0x44]` 的静态 tag **`unlock0`**（不是记录存储里的数据）；`flag([p1+0x64])≠0` 时再追加由 `0xed998` 全局缓冲（`0x5ee74` 初始化）提供的字段。seed_token 完整拼装序列见 docs/37 与 `0x82dd0–0x83048`。
- 静态公钥表（0x38 字节条目，如 0xd95c8名前为 `hedgehog`，`+0x28`=version 6、`+0x30`=u64 指针）指向 2048-bit RSA 公钥 blob：`0xd8f48`（`hedgehog`）、`0xd9150`（`lollipop`）、`0xd9358`（`kangaroo`），每条首 4 字节大端均为 `00 00 08 00`（0x800 bit）。

### 2.2 `secure` 的两条路径（记录 vs 分区）

- **`secure` 记录**：`0xa8d60`（clear unlock auth）在 `0xa8d70–0xa8d8c` 以 UTF-16 `secure`@0xc9dba 调 `0xa5a88`；成功后 `0xafdc8` 返回记录长度（`cmp x0,#0x3ff; b.ls` 要求 ≥0x400）。随后分配 0x800 池缓冲（`0x57e4`/`0xaf950`），`0x83e34`（`0xaf9bc` 包装）读 `secure` 分区 **0x400 字节**（返回值必须等于 0x400，`0xa8dcc–0xa8dd4`），再调 `0x15950(rec, h, 0, 0x800, buf)` → `0x15070` 验签（`0x15950` 末段 `[rec+0x28]` 回调并记录 status；`0x15070` 依据 rec 内字段选路，细节未逐行还原）。
- **`secure` 分区直接读取**：`0x781c4`（check_device_unlock_auth）先 `0x82d10("unlock")` 生成 seed_token 到 `sp+8`；`len=strlen(seed_token)`（`0x78270`）；分配 `len+0x201`（`0x78290`），`0x7829c` 得 `x22=len+0x200`；`0x782bc` 调 `0x83e34(0, "secure", 0w2=0x400, x3=len+0x200, x4=buf, x5=&out)`，要求 `out==len+0x200`（`0x782c8–0x782d0`）；随后 `0x782e4` 调 `0x831a4("unlock2"@0xbfea1, buf, len+0x200)`。即 **`unlock2` 验签的输入 = seed_token 前缀 + `secure` 分区提供的 0x200 个十六进制字符签名**。
  - 注意 `0x83e34` 入口未给 `x19` 赋值（`0x83e6c cbz x19`，隐式第 7 参数/被调用方约定），与 docs/37 记录的静态异常一致；logfs 实测锁态下依然打印 "verify failed, do nothing in lock!"，说明运行时该路径确实走到验签失败。
- **设备 dump（离线核对）**：`device_dump/secure.img` 10,485,760 B **全 0**（实测非零字节数 0），与 docs/32 一致 → 锁态下 `w21=1`，按 `0x782ec–0x78340` 分支打印并继续启动；解锁态 `w19=1` 时会走 `0x1ec90` 回 bootloader / "device is unlock,do not allow boot!"（docs/26、37）。

### 2.3 `unlock2` 验签（0x831a4）的静态流程

1. 参数检查（`0x831f0–0x83238`）：name/buf/len 非空，否则错误码 0x6f；`len<0x201` 错误码 0x70。
2. `0x83058(name)` 在静态表 0xd9560 查名，失败返回非 0。
3. `n = len - 0x200`（`0x8323c`）：前缀（seed_token）拷到 `sp+0x1e0`（`0x8324c`），最后 0x200 字节 ASCII 十六进制解码为 0x100 字节签名到 `sp+0xe0`（`0x83250–0x832b4`，支持大小写数字）。
4. `0x5ec3c(sp+0x360, 0x80)` + `0x1cfe0(prefix, sp+0x360)` 预检（失败码 0x71/0x72；这两个函数的具体语义未还原——`0x5ec3c` 可能取设备标识/绑定值，**未知**）。
5. 摘要：`0x71fc8` 用 `gBS+0x140`（LocateProtocol）取 GUID `55b1d734-c5e1-49db-9647-b16afb0e305b`（EFI Hash2 协议）→ `0x720e4` 以 `+0x18` 更新数据、`0x7220c` 以 `+0x20` 结束（`0x71fc8` 内 `+0x10` 初始化）。哈希算法 ID 未在静态片段中解析（**未知**）。
6. 公钥验证：`0x83660(1)` 取描述符（0xd9ae8，0x18 字节步长）；`0x83788(keyptr, keylen, sig=sp+0xe0, 0x100, hash, desc0, desc1, desc2)`：
   - `0x836b0` 读取 blob 首 4 字节大端作 modulus bits，仅接受 `0x800/0x1000/0x2000`；要求 `keylen == bits/4 + 8`（`0x8380c–0x83818`）；
   - `0x1cb40` 字节序转换后做 bignum 模幂/比较（`0x8385c–0x8389c` 及后续）；
   - 成功返回非 0；`0x83324–0x83334` 失败则继续遍历候选公钥（`0x833e8–0x83450`，按静态 key 表条目版本比较 `cmp w9,w10; b.gt`），全失败返回 0x74。成功返回 0。
   - 该结构是典型的 **RSA 签名验证（PKCS#1 v1.5 风格）**；填充校验/哈希比较的具体实现未逐行确认（**未知**）。

---

## 3. 从 Android/ABL 可写输入修改这些记录的路径

### 3.1 已实证可写且被 ABL 消费的：uefivarstore DataStore 变量

- ABL 通过 `gRT->GetVariable/SetVariable` 读写 uefivarstore（docs/35、37）：fastboot `oem set-gpu-preemption`/`oem set-hw-fence-value` 写 `GpuConfiguration`/`HwFenceConfiguration`（GUID `882f8c2b-…`，属性 7），Android uid0 可直接改 uefivarstore 块设备（docs/12/32 实验），这些变量被 `UpdateCmdLine(0x323c0)` 的 getter（0x38190/0x38050）读入 kernel cmdline。
- 但它们的消费端是 **`gRT` 变量服务**，不是 `fe2555be` 协议。静态核对：
  - `device_dump/uefivarstore*.img`（fresh/afterboot/afterwrite 等）中 `frp`、`secure`、`unlock`、`unlock2`、`GpuConfiguration` 的 ASCII 与 UTF-16 计数均为 0（`GpuConfiguration` 为 0 说明这些 dump 可能在写入前/变量名非 UTF-16 明文，需注意；docs/32 记录 afterwrite 的变量布局另有它文）。
  - `Oem set-gpu-preemption` 的 `GpuConfiguration` 值长度 ≤0xff、前缀固定，**无法**改记录协议对象；`DisplayPanelOverride` 写路径（0xab700）同样只影响 SetVariable 变量。
- 结论（事实）：**静态上不存在从 uefivarstore 变量名/数据到 `0xa5a88` 记录查找的映射**。若在 uefivarstore 中写入名为 `unlock2`/`secure` 的变量，`0xa5a88` 也不会去读它（该函数只 Go through HandleProtocol 与接口内存）。

### 3.2 fastboot 命令与 ABL 内部写入

- docs/37 命令表中没有写记录/写 `unlock2`/`secure` 记录/写 `secure` 分区 0x400 字节的 handler；锁态 `flash:`/`erase` 被拒（实测 "Flashing is not allowed in Lock State"）。`vivo_bsp unlock_vivo` 只读/验签后写 `devinfo[0x0d]/[0x0e]`，且需要 RSA 双闸（0x831a4）；`check_device_unlock_auth` 不写 devinfo。
- 唯一可能触达 `secure` 分区的 ABL 内写入没有找到（ABL 只是读）。`frp` 分区同理。

### 3.3 Android 侧块设备与内存写（边界）

- Android uid0 可写 `/dev/block/by-name/uefivarstore`（已实证），**是否可写 `secure`/`frp`/`abl_a` 等块设备**取决于 SELinux 与设备节点权限（未在本轮验证，**未知**）。
- 若可写 `secure` 分区：它只作为 `0x831a4` 的签名输入末尾 0x200 个十六进制字符；没有 vivo 私钥就无法生成通过 `0x83788` 的签名；改全 0/任意内容只会让 `w21=1`（锁态忽略、解锁态拒绝启动）。
- 若可写 `abl_a`/`abl_b` 分区：可改静态 `unlock2` 记录/公钥 blob，但需要 ABL 分区加载方的完整性校验能否通过（XBL 对 ABL 的验签/防回滚未分析，**未知**）；锁态 fastboot 不能烧 abl，Android 侧写 abl 分区权限同样未验证。即使改了 ABL 公钥，仍需让 `secure` 分区（或输入 blob）中的签名对应该公钥并满足 seed_token 拼接规则——这属于修改 ABL 镜像的利用前提，不是"改 unlock2 记录"的数据写入。

## 4. 事实 / 推断 / 未知

### 事实（静态可复核）
- ABL 0xd46a0 = GUID `fe2555be…`；0xa5a88 经 HandleProtocol(GUID)+`iface+0x38` 名字比较查找；句柄表来自 LocateHandleBuffer(BlockIo/SimpleFileSystem)（0x136d0 内 0x1377c/0x137ac）。
- 21/108 UEFI PE 含 GUID，7 个 PE 有代码引用（全部为同一共享查找辅助函数里的 HandleProtocol + `iface+0x38` 比较）；无 UEFI PE 以该 GUID 安装协议。
- `unlock`/`unlock2`/`edl`/`vivoroot` 在 ABL 静态表 0xd9560（0x68 步长）；`0x83058` 查它，`0x831a4` 用其验签，与 `0xa5a88` 无关。
- `secure` 记录经 `0xa5a88`，长度 >0x3ff；`0x83e34` 读 `secure` 分区 0x400 字节；check_device_unlock_auth 将 seed_token + 0x200 位十六进制签名交给 `0x831a4("unlock2")`。
- `0x83788` 密钥 blob 首 4 字节大端 ∈{0x800,0x1000,0x2000}，长度 = bits/4+8；静态公钥 `hedgehog`/`lollipop`/`kangaroo` 为 2048-bit blob（0x208 B）。
- 设备 `secure.img` 10 MB 全 0；`uefivarstore*.img` 无 `unlock/unlock2/secure/frp` 字符串；fastboot 无写记录 handler。

### 推断
- 高：`fe2555be` 协议是"按名称定位存储分区/记录"的对象接口，挂在 BlockIo/SimpleFileSystem 句柄上，`frp`/`secure` 记录来自分区/块设备侧，而不是 VariableDxe/TA 变量库或 uefivarstore。
- 高：`unlock2` 是 ABL 镜像内固定的验签策略（选 `hedgehog` 公钥、version 7、tag `unlock0`），不是运行期可变数据。
- 中：`0x831a4` 是 RSA PKCS#1 v1.5 型签名验证（Hash2 摘要 + RSA bignum 验签）；具体填充/哈希算法 ID 未定。

### 未知
- GUID 协议提供者驱动/模块（不在 uefi_unpack；可能在 XBL FV 或未解包镜像中）及其安装时机/访问控制。
- `frp`/`secure` 记录对象与物理 `frp`/`secure` 分区是否一一对应；`0x21070` 返回长度与分区大小关系；`frp` 记录 40 字节随机数据与分区前 40 字节是否同一内容。
- 0x831a4 中 `0x5ec3c`/`0x1cfe0` 的精确语义、Hash2 选用的哈希算法、RSA 填充方式、`0x836b0`/`0x83788` 内模幂细节。
- Android 侧对 `secure`/`frp`/`abl` 块设备的写权限；XBL/ABL 对 abl 分区的完整性校验机制；是否存在未分析的 fastboot handler/变量写入间接影响记录。

## 5. 复核线索（RVA 速查）

| 对象 | 位置 | 说明 |
|---|---|---|
| ABL GUID 常量 | 0xd46a0 | fe2555be… |
| ABL 记录查找 | 0xa5a88（调用 0xafe58 HandleProtocol；名字比较 0x1d64）；拷贝 0x5e808 | `iface+0x38` |
| ABL 句柄表 | 0xde000+0x268（计数 +0xc00，条目 0x18）；填充 0x136d0（0x1377c/0x137ac 为 LocateHandleBuffer BlockIo/FS） | 8×0xc08 |
| ABL 静态记录表 | 0xd9560；0x83058 查找 | `unlock` 0xd9748 / `unlock2` 0xd97b0 / `edl` 0xd96e0 |
| ABL 静态公钥 blob | hedgehog 0xd8f48 / lollipop 0xd9150 / kangaroo 0xd9358（均 0x208 B，0x800 bit） | 由 0x38 条目表引用 |
| ABL seed_token | 0x82d10（`&key=unlock0` 等） | 调 0x83058("unlock") |
| ABL check_device_unlock_auth | 0x781c4；unlock2 名 0xbfea1 | 0x782d4 调 0x831a4 |
| ABL unlock2 验签 | 0x831a4；Hash2 0x71fc8/0x720e4/0x7220c；RSA 0x83788/0x836b0 | 长度 >0x200，签名 0x100 B |
| ABL secure 清除/校验 | 0xa8d60 → 0x15950 → 0x15070；0x83e34 读 secure 分区 | 阈值 0x3ff |
| VariableDxe GUID/用法 | 文件 c3a18_8：GUID 0xd208；引用 0x61b0（函数 0x5e50） | HandleProtocol + 0x7058 比较 |
| UEFI 其他引用 | 78830_0:0x4974；9d8f0_0:0x4c18；116d08_8:0x316c；30a828_8:0x27f4；213388_8:0x20a4/0x55f0/0x588c；2410f0_0:0x199c/0x1a14/0x2864/0x28bc | 同形辅助函数 |
