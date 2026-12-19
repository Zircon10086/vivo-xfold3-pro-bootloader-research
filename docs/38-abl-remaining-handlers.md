# 38 · OS4 ABL 其余 fastboot handler 静态审计

> 2026-12-15 · 仅离线静态分析（pefile + Capstone），未连接设备、未改镜像/源码。
> 对象：`out/abl-os4/pe_fv0__48_lz_0__78_1c.efi`（ImageBase=0，RVA 即文件偏移）。
> 前置：docs/37（变量注入 handler、解锁鉴权路径已知结论不再重复；本文补审其余 handler）。
> 命令表：`0xd3c50–0xd3ecf`（每项 `{name_ptr, handler_ptr}`，末尾新增发现 `0xd3ec0 "oem memtest" → 0xae2d0`）。

## 0. 结论摘要（先看这里）

1. **没有任何新的 handler 能写 UEFI 变量（gRT->SetVariable）**。全 PE 中 `SetVariable` 包装 `0xafb10/0xafb48` 的调用者只有 `0xabad0/0xabbdc`（`set-hw-fence-value`）和 `0xabae8/0xabbf4`（`set-gpu-preemption`）。也**没有**新的“变量名/数据可控”原语；可进入 cmdline 的仍是 docs/37 已报告的两个固定变量（`GpuConfiguration`、`HwFenceConfiguration`）。
2. **锁态下未发现可写分区/文件/配置的路径**。所有写盘类 handler 要么在入口直接查 `0x41200()`（当前解锁态 = `devinfo[0x0d] || [0xeb8f8]`），锁态返回错误；要么（`audio-framework`、`enable/disable-charger-screen`、`off-mode-charge`）只通过厂商协议写固定配置槽，**不涉及解锁状态**、变量名/目标都不可控。
3. **未发现越界/内存破坏 bug**。所有可变长输入进入固定缓冲前都有长度上限（`AsciiStrnCpyS/AsciiStrnCatS`、`len<0x11`、`strlen<0x48`、`max download size` 检查等），未发现参数长度校验缺失导致的可控溢出。`download` 有一个由固定格式串决定的偏移计算，未能确认其头部长度 >13 的可能，但不接受用户输入，列为低置信待核项（§4）。
4. **没有绕过解锁鉴权的状态写入**。`flash:`/`erase:`/`set_active`/`update-app`/`bspdebug`/`memtest`/`reboot-edl` 的锁态判断都是对 `0x41200()` 返回值的直接分支；命令表按精确前缀匹配，大小写/额外参数不会跳过判断。`oem reboot-edl` 的锁态分支要求 `0xa8c64(..., "chocolate")` 验签通过才重启进 EDL。
5. **解锁状态相关变量零命中**：`devinfo[0x0d]/[0x0e]` 只由 `0x41ae0` 写（唯一入口 docs/37 §3.1 的 `0xa8fc4`），记录存储（`unlock/unlock2/secure/frp`）在所有新审 handler 中都没有写入调用。
6. **值得记录的锁态放行非写入路径**：`oem memtest`(0xae2d0) 锁态直接静默返回（无响应）；`getid`/`getcpuid`/`oem overlay_cfg`/`oem overlay_efs`/`oem op-entry`/`oem optr-flag` 均无锁态检查，但只读/仅输出（后两者读全局状态字符串）。

## 1. 逐 handler 审计

统一约定：handler `x0` = 命令后的参数字符串（NUL 终止）；`0x41200()` 返回 0=锁定、1=解锁（docs/37）。`0xaf7d8/0xa5744/0xa5638` 为 fastboot 响应/日志 thunk，`0xafa68` 等为编译器栈 cookie/栈摘要 thunk。

### 1.1 `oem update-app` · 0xad21c

- 锁态检查：`0xad234 bl 0x41200; 0xad238 tst w0,#0xff; 0xad23c b.eq 0xad29c` → 锁态走到 `0xad29c`，响应字符串 `0xbd000+0xfba` = **"Command is not allowed in Lock State"**。**无绕过**（无非锁态分支汇合、无前缀/大小写特判）。
- 解锁后伪代码：
  ```
  blob = Alloc(0x7ec)                       ; 0xad240/0xad244/0xad248
  if blob==NULL -> 走 0xad2b8 错误路径
  if !(arg[0]==' ' && arg[1] in '0'..'9')   ; 0xad254-0xad26c 区间检查
       -> "Invalid Input Parameters" (0xad270-0xad278)
  memset(blob, 0, 0x7ec)                    ; 0xad328-0xad338 (0x6f60)
  blob[0x1c]=1; blob[8]=arg[1]-'0'; blob[9..0xb]=0; blob[0x1d..0x1f]=0
  memcpy(blob+0xc, "BACKUP!", 7)            ; 0xad384 (0x46f4), 字符串 0xb9a17
  r = 0x3f140(blob)                         ; 0xad38c
  r!=0 -> "Write Backup Fail,%r" (0xc62ab) ; 否则 OK
  ```
- `0x3f140`：先校验指针非空，调用 `0x3d360(blob)`（do_md5_update；空指针才报错），成功路径在 `0x3f304–0x3f324` 调 `0x3d560(GUID@0xd45b0, blob, 0x7ec, 0x8ce000)`；日志字符串 `0xc74d6` 为 "UpdateIQooNVToolItem() Error in Write Msg to BackupTool partition"，即写入 **BackupTool 消息**（GUID 标签 0xd45b0，0x7ec 字节）。
- 输入约束：仅接受 `" <digit>"`（1 个空格 + 1 个 ASCII 数字 0–9）；目标/长度固定，无参数拼入 blob（只有 1 字节数字变化），无越界。结论：**写固定目标（BackupTool）+ 锁态拒绝；无 bug；不写解锁状态。**

### 1.2 `oem overlay_cfg` · 0xadf40、`oem overlay_efs` · 0xae12c

- **均无锁态检查**（不调用 0x41200）。
- `overlay_cfg`：
  ```
  p = 0xafa80(...)                         ; 返回缓冲区（分配/日志 thunk）
  if p==NULL -> "overlay_cfg=null" 类错误路径
  early_get_project_name(sp+8)             ; 0xafcf4 -> 0x1c860(sp+8,0x10)
  if strcmp(sp+8, "PD2307") != 0 -> w20=0
  else { early_get_boards_version(sp+0x18,0x10) ; 若成功（0xae108-0xae124）
         0x265c(sp+0x1a, str@0xba000+0xdd2, 1, 1); w20 = (x0==0) }
  snprintf(sp+0x28,0x40,"overlay_cfg=%d",w20)  ; 0xadf74-0xadf88
  memset(buf,0,0x80); 响应 OK（0xa5744），0xaf800/0xaf7d8/0xaf8c4
  ```
  `str@0xba000+0xdd2` 仅 1 字节常量（版本后缀）；`0x265c` 是带长度检查的拷贝封装，目标为栈上 0x10 字节缓冲。**没有调用文件/分区/变量写原语**（无 0xafb10/0xafb48、0x14b40、0x15ad0、0x3d560、0x3f140）。实际只是读取项目名/板版本、拼日志并回 OK。
- `overlay_efs`：同样只 `0x47680(sp+0x18,0x10)` 取 boards version；空则 `snprintf("overlay_efs=null, hw_verson=%a,build_project:%a")`，非空则仅日志；随后同样响应。**没有 EFS/文件路径解析，也就没有路径穿越面**。
- 结论：**名称为 overlay 配置，但本 PE 内实现为只读查询 + 日志，无写盘、无变量写、无 bug；不写解锁状态。** 真正的 overlay 落盘若存在，在其它模块（未在本 PE 命令表范围内）。

### 1.3 `oem op-entry` · 0xacb50、`oem optr-flag` · 0xacbdc

- `op-entry`：
  ```
  x19 = 0xe9e18（全局字符串缓冲）
  if strcmp(x19, "")==0 { x19 = (strcmp(0xe9d58,"")==0 ? "UNKNOW"@0xc6cd5 : 0xe9d58) }
  snprintf(sp+8,0x40,"\t%a",x19); 响应；0xaf800(0xa8be0(1)); 0xaf7d8
  ```
  仅把内存中的 entry 状态字符串格式化返回，**无写操作**。
- `optr-flag`：同上比对 `0xe9dc0` 与 `""`（0xc5a0c），选 `"UNKNOW"` 或该缓冲，`snprintf("\t%a")` → 响应；`0xaf800` 调 `0xa8be0(1)`：该函数轮询协议状态到 `state==2 && low_nibble==1`，仅当入参 `w19==0` 时才写 `[0xf5000+0x1f8]`；此处传入 1，**不产生写入**。结论：**纯只读/日志输出；不写变量；无 bug、不写解锁状态。**
- 输入：两 handler 均不读取 x0 参数内容（不解析 arg），无用户数据进入。

### 1.4 `oem memtest` · 0xae2d0（命令表 0xd3ec0）

- 锁态检查：`0xae2fc bl 0x41200; 0xae300 tst; 0xae304 b.eq 0xae410`。锁定直接走到函数 epilogue **静默返回**（无 OKAY/FAIL 响应）。**无绕过**。
- 解锁后：
  ```
  memset(sp+8,0,0x28)
  if arg==NULL||arg[0]==0 -> "MemTest: invalid parameter"
  AsciiStrnCpyS(sp+0x30, 0x40, arg, 0x40)   ; 0xae330，有界
  argc = 0x8e1c0(sp+0x30, 0x11, sp+0x80, sp+8) ; 最多 0x11 个参数，0xae344
  if argc >= 2:
      w8 = 0x7788ccdd; [sp+8]=w8
      0x8ebc0(sp+8, 0x200)                 ; 0xae368
  ```
- `0x8ebc0` 校验参数后 `0x8ece0 bl 0x3d560(GUID@0xd4570, param, len≤0x200000, 0x200000)`，失败日志 `0xc3a24` "MemTest: failed to write parameter to partition"。即参数由文本解析后写入固定 GUID 标签的 **memtest/BACKUPTOOL 消息区**。
- 缓冲区：命令文本 0x40 栈缓冲有界；解析输出 0x200 缓冲由 `0x8ebc0` 内部管理（未见用户可控长度直接 memcpy）。结论：**解锁后可写固定目标（固定大小/固定 GUID），锁态拒绝；未发现越界；不写解锁状态。**

### 1.5 `oem audio-framework` · 0xac358

- **无锁态检查**。伪代码：
  ```
  p = (arg[0]==' ' ? arg+1 : arg)         ; 0xac36c-0xac374 (x9=arg, ldrb [x9],#1)
  len = strlen(p); r = 0x41580(p, len)    ; 0xac378-0xac384
  r!=0 -> "Failed to store Audio framework" (0xb9f60)；否则 OK
  ```
- `0x41580`：
  ```
  if (len >= 0x11) -> "Audio framework is invalid, size too large!" (0xb44d9), 返回错误
  ; len ∈ [0,0x10]
  proto = [0xd9cf8]（VB/厂商协议）
  vtable[+0x168](0xea000+0xc30+0xc90, 0x10, 0)   ; 清零 16 字节字段
  vtable[+0x160](0xea000+0xc30+0xc90, p, len)     ; 拷贝用户串（≤16）
  0x14b40(1, 0xea000+0xc30, 0xcc8)                ; 持久化整块配置
  ```
  `0x14b40`：`LocateProtocol(GUID@0xd4780 = {8e5eff91-21b6-47d3-af2b-c15a01e020ec})`（vtable+0x140），然后 `vtable[+8](iface, 1, buf, 0xcc8)`；失败日志 "Unable to locate VB protocol"。
- 结论：**写入固定配置块（0xea000+0xc30，0xcc8 字节）的固定字段（偏移 +0x210，16 字节），数据为最多 16 字节用户字符串；无变量名/长度/地址可控，无越界；无锁态检查但目标不是解锁状态**。`0x14b40` 同被 charger-screen 等使用（见 §1.10），属厂商配置协议持久化，不是 gRT SetVariable；是否跨重启落盘由该协议决定（本 PE 内无法进一步判定，推断为持久化配置）。

### 1.6 `oem bspdebug` · 0xac3b8（表内重复两项 "oem bspdebug "）

- 锁态检查：`0xac3c8 bl 0xafa74`（`0xafa74` 尾跳 `0x41200`）；`0xac3cc tst; b.eq 0xac484` → 锁态输出 **"CmdOemConfigBspDebug not support"** (0xc1825)。**无绕过**。
- 解锁后：`0xac420 bl 0x5f0e0(arg)` → 解析文本写入全局 `0xeb000+0xaf0`（先 `memset(...,0,0x440)` 0x5f210-0x5f21c；首个 token 用 `AsciiStrnCpyS(dst,0x20,arg,idx)` 0x5f350，后续用 `AsciiStrnCatS(dst,0x400,arg+idx,strlen-idx)` 0x5f5a4，有界），随后 `0x5f5c0 bl 0x15ad0(GUID@0xd45a0, 0xeb000+0xaf0, 0x440)` 写入 **misc 分区**（字符串 `0xb820b` "Writing to misc partition done state: %r"）。成功→OK，失败→"CmdOemConfigBspDebug set para false!!!"。
- 注意：这是**解锁状态下向 misc 写入最多 0x440 字节、内容受参数文本影响**的写盘原语；但被 `0x41200()` 硬门禁，且写入是固定 GUID/分区、无长度溢出（`0x3904` 的 DestMax 固定）。**锁态不可达；不写解锁状态。**

### 1.7 `getvar:` · 0xabe68

- 无锁态检查（读命令）。分支：
  - `arg == "all"`（0xb9f5c）：遍历 `[0xf5000+0x238]` 链表，每项 `{+8:name, +0x10:value}`，用 `snprintf/snprintf` + `AsciiStrnCatS` 拼入 0x40 栈缓冲，`0x3c70` DestMax=0x40、`0x3904` DestMax=0x40，逐项响应。名字/值来自固件全局表，**用户不参与拼接**。
  - `arg` 以 `"partition-"` 开头（`0xabe7c/0xabe90 bl 0x27b8` 为子串查找）：查分区并返回其信息（`0xac008-0xac088`，有 `strlen` 与 0x40/长度检查 `0xac050-0xac058`，`0x3c70` 有界），写入的是栈/响应缓冲。
  - 其它：在全局链表匹配变量名（`0xac08c-0xac0b8`），命中返回值并响应；未命中返回 "GetVar Variable Not found"。
- 结论：**只读**；无用户数据写入存储、无越界证据；不写解锁状态。

### 1.8 `download:` · 0xac104

- 无锁态检查（下载阶段，正常 fastboot 流程）。
- 伪代码：
  ```
  "DATA" 常量 (0x41544144) -> sp+0x208
  size = 0x28ec(arg) (AsciiStr to u64) ; 0xac14c-0xac150
  [0xf5000+0x1f8] = size
  if size > [0xf5000+0x228] (max download size) -> "Requested download size is more than max allowed" + FAIL
  snprintf(sp+8, 0x200, fmt@0xc9bb2)             ; 0xac258-0xac268
  len = strlen(arg) (0xaf864); 复制 arg 到 sp+0x208+w20, 长度 0xd-w20 ; 0xac27c-0xac288 (0x3904)
  vtable[+0x160](sp+0x208, 0xd)                  ; 0xac294-0xac2a8
  [0xf5000+0x1dc]=1; [0xf5000+0x200]=0           ; 0xac2ac-0xac2bc
  send fastboot INFO 0x81 with 13 bytes "DATA"+... ; 0xac2c0-0xac2dc
  ```
- 输入约束：size 解析为 64 位并受 max 上限；协议缓冲 sp+0x208 位于 0x220 栈帧末尾，仅 0x18 字节可用，写入终点固定在 +0xd（13 字节）；`0x3904` 行内长度检查（`0xac050` 同款检查风格）。**未发现实际可触发的溢出**；`w20` 来自 `0x5a54` 返回值/编译器 outlining，未在静态中完全展开，固定格式串不含用户格式符，低风险待核（§4）。结论：**只读/协议握手，不写持久状态；不写解锁状态。**

### 1.9 `flash:` · 0xa9b7c、`erase:` · 0xab00c、`set_active` · 0xa6da4

- 三者的锁态门禁都是直线判断，**无绕过**：
  - `flash:` `0xa9c40 bl 0x41200; 0xa9c44 tst; 0xa9c48 b.eq 0xa9ca0` → "Flashing is not allowed in Lock State" (0xc17da)。解锁后另有 `0x41280()`、`0x9810()`、`0x60fe0()`（`==2` 才允许特殊路径）、`0xaee24/aee8c`（per-partition 规则检查）；错误输出 "Flashing of %s is not allowed in %a state"。校验 `strlen(arg)<0x48`（0xa9bf0），分区名解析 `0xaff2c`，参数不会被拼入缓冲。
  - `erase:` `0xab08c bl 0x41200; 0xab090 tst; 0xab094 b.eq 0xab0ec` → "Erase is not allowed in Lock State" (0xbc0d9)。同样解锁后检查 `0x41280/0x9810/0x60fe0/aee8c`，分区名 `strlen<0x48`（0xab050）后用 `0x2918` 解析。
  - `set_active` `0xa6dfc bl 0x41200; 0xa6e00 tst; 0xa6e04 b.eq 0xa6e48` → "Slot Change is not allowed in Lock State" (0xc537c)。解锁后还要求 `0x9810()` 为真、`0x60fe0()!=3`（merging 状态拒绝），参数后缀校验 `_a/_b`（0xa6f0c-0xa6f20，长度 ≥3 0xa6e90，`Invalid Slot`）。
- 命令表按精确前缀匹配（0xd3c50 起），大小写/前缀/额外参数无法绕过上述分支；没有发现参数注入导致锁态检查被跳过的路径。**结论：锁态均拒绝分区操作；不写解锁状态；无越界。**

### 1.10 `oem enable-charger-screen` · 0xab488、`oem disable-charger-screen` · 0xab510、`oem off-mode-charge` · 0xab598

- 三者均**无锁态检查**，最终写同一个厂商配置块（固定槽），不是 UEFI 变量：
  - enable：`w0=1 → bl 0x413f0`；disable：`w0=0 → bl 0x413f0`。`0x413f0`：若当前值（`0x41350` 读出）不同，则写 `[0xea000+0xc30+0xf] = 值`，调 `0x14b40(1, 0xea000+0xc30, 0xcc8)` 持久化（与 §1.5 同一协议 GUID `8e5eff91-...`）；日志 "Enabling/Disabling Charger Screen"。
  - off-mode-charge：从 arg 中 `0x27b8` 找 "off-mode-charge" 尾部，比较 "0"/"1"（0xab5e0/0xab5f4，字符串在 0xba000+0xdd2 与 0xc1000+0x823），其它输入 → "Invalid input entered" / "Enter fastboot oem off-mode-charge 0/1"；把日志 `"Set off mode charger: "+arg`（`AsciiStrnCatS` DestMax 0x40，截断有界）后调 `0x413f0(w20=0/1)`。
- 结论：**固定 1 字节配置写入（可跨重启由厂商协议持久化），无变量名/地址可控，无越界；不写解锁状态**。off-mode-charge 的日志缓冲是 0x40 截断，无溢出。

### 1.11 `oem reboot-edl` · 0xadd98

- 入口 `0xaddb8 bl 0xafa74`（→`0x41200`）；`0xaddbc tst; b.eq 0xade24`。
  - 解锁态：`0xaddc8` 响应 "device is unlocked , rebooting edl"，`0xafe80(0)`，`0x1ec90(0xff)` 重启进 EDL。无变量/状态写。
  - 锁定态（0xade24）：`[0xf5001e0]=1`；`0xade40 bl 0xac4b0`（getid）生成 seed_token 到 `0xf5001e0+0x57a`，长度检查（0xade50-0xade58 区间检查，超限走 assert），随后 `0xade70 bl 0xa8c64(buf@0xf5000+0x75a, len, "chocolate"@0xb5662)` 做记录/签名验证；`0xade74` 检查返回码，失败输出 "fastboot check Signature fail..."，成功 `0xaddd0` 走 `0xafe80(0)` + `0x1ec90(0xff)` 重启 EDL。
- 结论：**锁态需 "chocolate" 密钥验签通过才进 EDL，未发现可绕过的分支；不写解锁状态。**

### 1.12 `reboot` · 0xabd7c

- 无锁态检查；直接响应 OK（`0xaf7d8`）→ `0xaff48` 执行重启（失败 "Failed to reboot"）。参数不解析、无状态写。**只读/重启；不写解锁状态。**

### 1.13 `getid` · 0xac4b0、`getcpuid` · 0xac768

- `getid`：无锁态检查。根据 `[0xf5001e0]` 字节选择 seed 名称 `"edl"`(0xba8ef) 或 `"unlock"`(0xc909e)，`0xac4f8 bl 0x82d10(name, buf@0xf50055a, 0x200)` 生成 seed_token；失败回 "seed_token Fail"；成功用 `0x5b4c` 格式化为 `"INFO%s"`（0xac56c-0xac590），并通过 fastboot 响应输出（`0xa5794/0xaf800` 等）。写入的仅是固件全局响应/种子缓冲 `0xf5000+0x1dc` 与 `0xf5000+0x55a`（0x200），**不是 UEFI 变量/分区/记录**；长度受 0x200 约束。
- `getcpuid`：无锁态检查。读取 `"cpuid"` 相关数据后调用 `0x82d10("seed_token_for_dp", ...)`（日志 `0xc4d9`/`0xbf80`），返回 `INFO` 响应；只写全局响应缓冲。结论：**只读/生成种子并回显；无解锁状态写入；无内存破坏。**

### 1.14 `oem getinfo` · 0xad3b8、`oem get-info` · 0xadc80、`oem product-model` · 0xacb00 及 device-* / getid 类只读命令

- `oem getinfo`（0xad3b8）：无锁态检查。要求 2 个参数（`0xad5c4` "getinfo need 2 args"）；`0xa5a88` 查命名记录、`0xa9660`/BlockIo/分区/文件读取（`0xad9f0 blr x9` 读数据），输出 `KeyValue: [%a]`、"BlockIo size/slice/Lba" 调试日志。调用列表中没有 SetVariable/写分区/写文件原语（无 0xafb10/0xafb48/0x14b40/0x15ad0/0x3d560/0x3f140）。**只读。**
- `oem get-info`（0xadc80）：仅检查参数、比较 `oem_file_name/oem_version`、输出日志/响应（"No such command"）。**只读。**
- `oem product-model`（0xacb00）、`oem device-imei`（0xacc2c）、`oem device-oemname`（0xacc7c）：比较全局字符串与空串/关键字后只输出 `"\t%a"` 日志，无写。
- `oem device-name`（0xacccc）、`oem device-id`（0xace10）、`oem ufs-id`（0xacf34）、`oem device-sdk`（0xad0a0）：读取 vendor image/EFS/硬件 ID（`0x60aa0/0x1afc0/0xaf440` 等），仅输出 `device-id=%a`/`ufs-id=%a`/`product.version=`/`fingerprint.abbr=` 响应；无锁态检查但**只读**，无写盘/变量写。
- 结论：**均只读/日志输出；未发现越界；不写解锁状态。**

### 1.15 其它（已覆盖但补充确认）

- `oem set-gpu-preemption` / `oem set-hw-fence-value` / `oem select-display-panel` 见 docs/37；本轮全局扫描再次确认：`0xafb10/0xafb48` 仅被这两处的四个调用点使用，**没有新的 SetVariable 写者**。
- `oem reboot-edl` 锁态调用的 `0xac4b0`（getid）本身不写持久状态。
- 全局 `0x41200()` 调用点（`0x41cf0, 0x7764c, 0x779b4, 0x781e0, 0x78654, 0x856e0, 0xa6dfc, 0xa87ac, 0xa940c, 0xa9588, 0xa9c40, 0xab08c, 0xabccc, 0xad234, 0xae2fc, 0xaed8c`）：其中 `0xabccc` 在 `oem device-info` 类只读路径，`0xaed8c` 在其它启动路径（未展开）；本轮各写 handler 的锁态门禁均直接消费 `0x41200()` 返回值。

## 2. 写面汇总表（本轮）

| handler | 锁态 | 写目标/动作 | 数据可控性 | 写解锁状态 | bug |
|---|---|---|---|---|---|
| update-app 0xad21c | 拒绝 | 0x3d560(GUID@0xd45b0, blob 0x7ec, "BACKUP!") 写 BackupTool 消息 | 仅 1 字节数字 0–9 | 否 | 无 |
| overlay_cfg 0xadf40 | **无检查** | 无（仅查项目/板版本+日志+响应） | — | 否 | 无 |
| overlay_efs 0xae12c | **无检查** | 无（仅查板版本+日志+响应） | — | 否 | 无 |
| op-entry / optr-flag | 无检查 | 无（比较全局字符串、日志、协议轮询） | 无 | 否 | 无 |
| memtest 0xae2d0 | 静默拒绝 | 0x3d560(GUID@0xd4570, param≤0x200000) | 文本解析（0x40 有界） | 否 | 无 |
| audio-framework 0xac358 | **无检查** | 0x14b40 持久化固定配置块 0xea000+0xc30（0xcc8）字段 +0x210 | ≤16 字节字符串 | 否 | 无（len≥0x11 拒绝） |
| bspdebug 0xac3b8 | 拒绝 | 0x15ad0 写 misc 0x440 字节 | 文本解析（0x20/0x400 有界） | 否 | 无 |
| getvar 0xabe68 | 无检查 | 无（只读全局表/分区信息） | 只读 | 否 | 未见 |
| download 0xac104 | 无检查 | 仅协议握手/全局标志；无持久写 | size 上限校验 | 否 | 待核偏移头（低置信） |
| flash/erase/set_active | 拒绝 | 分区写/擦/切槽（仅解锁态） | 分区名有界 | 否 | 无（锁态门禁直判） |
| charger/off-mode-charge | **无检查** | 0x14b40 固定配置块字段 +0xf（1 字节 0/1） | 仅 0/1 | 否 | 无 |
| reboot-edl 0xadd98 | 锁态需 "chocolate" 验签 | 仅重启；解锁直接进 EDL | — | 否 | 无绕过 |
| reboot / getid / getcpuid | 无检查 | 全局响应/种子缓冲；重启 | 只读 | 否 | 无 |
| getinfo/get-info/product-model/device-* | 无检查 | 无（只读/日志/响应） | 只读 | 否 | 未见 |

## 3. 结论要点

1. 锁态下**没有找到**新的可写分区/文件/危险变量的 handler；所有实际写盘 handler（update-app/bspdebug/memtest/flash/erase/set_active）都直接以 `0x41200()` 返回值门禁，且未发现分支级绕过。
2. 有写行为但无锁态检查的是 `audio-framework` 与 `charger-screen/off-mode-charge`、`overlay_*`（后者只读）：它们只经厂商协议 `0x14b40` 写固定配置块固定槽（1 或 16 字节），不涉及 `devinfo`、`unlock/unlock2/secure/frp`、`uefivarstore` 变量名，无法作为“任意变量写”原语。
3. 唯一被记录为“输入可影响写盘内容”的锁态受阻路径是 `oem bspdebug`（misc 0x440 字节）与 `oem memtest`（固定 GUID 参数区）；两者均需先解锁，当前锁态无法用作提权/解锁原语。
4. 解锁状态写入面仍只有 docs/37 所述 `0xa8fc4`（RSA + secure 双闸后写 `devinfo[0x0d]/[0x0e]`）；本轮未发现旁路或状态混淆。

## 4. 未决/待核（低置信，不影响主结论）

- `download:` 中 `w20` 来自 `0x5a54`（固定格式串 `0xc9bb2`）的返回值/编译器 outlining，静态未完全展开；若该值 >13 则 `0xd-w20` 无符号下溢可能导致 0x3904 拷贝超界，但源头不含用户输入且协议缓冲仅 13 字节，推断不可控；建议后续用模拟器验证 `0x5a54` 返回。
- `audio-framework`/charger 配置经协议 `0x14b40`（GUID `8e5eff91-21b6-47d3-af2b-c15a01e020ec`）的持久化落点（分区/uefivarstore/其它）在 ABL PE 内未展开，无法排除其写入块被其它阶段消费而间接影响启动，但“变量名/长度/地址”均不可控。
- `0xae434` 起的函数（"Failed to publish a variable readable"）把条目挂到 `[0xf5000+0x238]` 只读变量表（供 getvar "all" 用），属内存发布，不落盘；其全部调用者未逐个审计。
