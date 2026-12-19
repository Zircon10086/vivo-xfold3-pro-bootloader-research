# 37 · OS4 ABL fastboot OEM handler 与解锁鉴权评估

> 2026-12-15 · 仅离线静态分析（PE + Capstone），未连接设备、未改任何镜像/分区/源码。
> 对象：`out/abl-os4/pe_fv0__48_lz_0__78_1c.efi`（ImageBase 0；SHA-256 `aae2382c…`，与 docs/28、29 一致）。
> 方法：pefile 解析、Capstone 反汇编、`.text` 内 adrp+add/ldr 交叉引用扫描、字符串与设备日志（`device_dump/stage-20261215/logfs.bin`）比对。以下 RVA 均为未重定位 RVA（=PE 内地址，各节 PointerToRawData≈RVA）。

## 0. 结论摘要（按问题）

1. **`oem set-gpu-preemption`（0xabb7c）没有内存越界**：参数经 `AsciiStrnCatS(dst, 0x100, arg, len)` 拼进 0x100 字节栈缓冲后，以 `DataSize=strlen` 写入 UEFI 变量 `GpuConfiguration`（GUID `882f8c2b-9646-435f-8de5-f208ff80c1bd`，属性 7，**无 NUL 结尾**）。**没有“长度恰为 1 且值为 0/1”校验**，因此任意 <=230 字符字符串（含空格）可持久注入内核 cmdline；**无参数时不读旧值、不拒绝，直接把前缀 `" msm_kgsl.preempt_enable="` 当值写入**，这直接解释了实测崩溃循环。`oem set-hw-fence-value`（0xaba70）是**完全同构**的第二处，写 `HwFenceConfiguration`（前缀 `" msm_hw_fence.enable="`），属同类的未修复点。
2. **`UpdateCmdLine`（函数起点 0x323c0）对 `GpuConfiguration`/`DisplayPanelConfiguration`/`HwFenceConfiguration` 的 GetVariable 均不复位静态 DataSize**（0xd5208 / 0xd51f8 / 0xd5200，初值 0x100 / 0x200 / 0x100）。该缺陷**不会造成 GetVariable 侧写越界**（拷贝量受 *DataSize 约束），其确定效果是：第二次调用遇到变量变长时返回 `EFI_BUFFER_TOO_SMALL`（Gpu 路径跳过拼 token，Display 路径忽略错误用旧缓冲）；变量变短时缓冲尾部旧字节/旧 NUL 残留可被 `strlen` 读回。若变量数据长度恰等于缓冲大小且无 NUL（Display 0x200 / Gpu 0x100），`strlen` 会读过缓冲进入相邻 BSS（0xe94b8、0xe95d8…）并把后续内容拼入 cmdline；但目标缓冲由 0x31c00 动态分配同长度内存，**不是可控写溢出**。要触发“两次调用且长度变化”，需同一 ABL 运行中 `UpdateCmdLine` 被调 ≥2 次；静态只发现单一调用点（0x8e84 调 0x323c0，位于启动函数 0x72a0），是否重试/多槽重入 **未知**。当前结论：**未证明可控越界**。
3. **`check_device_unlock_auth`（0x781c4）不是 RSA 验签入口本身**，而是启动期一致性检查：`w19=当前解锁态(0x41200: devinfo[0x0d] || 0xeb8f8)`；生成 `seed_token`（0x82d10，查记录 `unlock`，读取 emmcid 等设备标识拼串）；读 `secure` 分区（0x83e34），把 `seed_token + 0x200 字节十六进制签名` 交给 `0x831a4("unlock2", …)` 按记录 `unlock2` 验证（0x831a4 才是 RSA/签名验证器，0xa8c64 是它的 key 名选择包装）。分支：**锁定态验签失败→忽略并继续启动**（日志 “verify failed, do nothing in lock!”，与实测 logfs 完全吻合）；**锁定态验签成功→调用 0xa8d60 “clear unlock auth”**（读记录 `secure`+读 `secure` 分区 0x400 字节→0x15950→0x15070 验签；成功返回 0）；**解锁态验签失败→打印 “verify fail! rebooting…” 后复位/拒绝启动**；**解锁态验签成功→ “verify pass in unlock!” 正常启动**。该函数**不写 devinfo、不产生解锁**。
4. **非 RSA 解锁路径**：`0xa8fc4 vivo_bsp unlock_vivo` 先做 `0xa8c64(0xf575a, len, "hedgehog")`，按 key 记录名 `unlock`（`chocolate` 时为 `edl`）调 `0x831a4` 验签，失败即 “ check Signature Fail”（实测）；之后 `0x15e90` 取 SecureBootStatus（MMIO `0x221c8604`，实测 reg=0x30 非零），**为 0 才跳 0xa940c 跳过第二道 `secure` 记录验签（仍不是免签，第一道 RSA 必过，本机也不是 0）**；为真时再过 `secure` 记录+分区校验，成功后才在 `0x41200()==0 && [0xe9cd8]==0` 时经 0x41ae0 写 devinfo[0x0d]=[0x0e]=1 并置 0xeb8f8/8f9=1。**没有找到非 RSA 即可写解锁状态或让启动鉴权通过的分支。**
5. `unlock`/`unlock2`/`secure`/`frp`/`edl` 是**变量/记录存储协议**（GUID `fe2555be-d716-4686-b9d0-79db5921b70d`，寄存器表 0xd9000+0x560、0xde000+0x268）里的**命名记录**，不是 UpdateCmdLine 那类 gRT 变量；fastboot 命令表中**没有任何 handler 写这些记录**。它们是否落在可写 `uefivarstore` 未证实（设备 uefivarstore dump 中无 `unlock/unlock2` 痕迹）。
6. `seed_token` 的 `*_dp` 变体字符串（`seed_token_for_dp`、`makedp seed_token_for_dp SUCCESS`、`AT mode!` 的另一处、`clear unlock auth fail` 等）经扫描无直接代码引用（很可能是共享源码编入的死字符串/被编译掉的调试串）；`AT mode!` 唯一引用在 `bbk unlock_vivo`（0xaca4c）的日志分支，只读状态、不写任何解锁位。
7. `IsAllowUnlock`（记录 `frp` 末字节 bit0，写 0xf5000+0x1e8，0xa8a44）在 `unlock_vivo`/`lock_vivo`/`check_device_unlock_auth` 中**未被引用**；直接地址扫描未发现其它读者（除日志 0xa8954）——未发现它是许可位，语义未知。

---

## 1. CVE 相关 handler 逐项分析

### 1.1 公共调用约定与工具函数

- fastboot handler 表：见 §5。handler 入参 `x0 = 命令后的参数字符串`（已 NUL 终止；实测无参时为空串）。
- `0x3f660(dst, src, size)`：带栈 cookie 的有界复制封装（行为同 `AsciiStrnCpyS`/memcpy 包装，size 为 DestMax）。
- `0x3c70(dst, destMax, src, count)`：EDK2 `AsciiStrnCatS` 形态，按 `destMax` 截断，**返回值被忽略**。
- `0x3f660`/`0x3c70` 均带 MSVC stack-cookie 校验（0xd5008）。
- `0xafb10/0xafb48`：读取 gRT（`[0xda058]`）的 `SetVariable`（+0x58）并调用；`0xafb78`：先复制日志前缀到 `sp+0x108`（0x40）；`0xaf864`=strlen；`0xafd04` 仅是编译器用于比较长度的 thunk（`x19=x0`，返回 flags）。

### 1.2 `0xabb7c` · `oem set-gpu-preemption`

伪代码（RVA 标注）：

```
[0xabb7c] buf[0x100] @ sp+8 ; logbuf[0x40] @ sp+0x108
0xabb98  copy(logbuf, "Set GPU HW Preemption: " @0xd4190, 0x40)     ; 仅日志
0xabbac  copy(buf, " msm_kgsl.preempt_enable=" @0xd41d0, 0x100)     ; 25 字符
0xabbb0  while (*arg == 0x20) arg++;                                ; 去前导空格
0xabbd8  AsciiStrnCatS(buf, 0x100, arg, strlen(arg));               ; 0x3c70，有界
0xabbdc  len = strlen(buf)                                          ; 0xafb10 同时装 x20=SetVariable
0xabbf4  SetVariable("GpuConfiguration" @0xc9d58, &GUID@0xd4530, 7, len, buf)  ; 0xafb48
0xabbf8  若返回错误(tbnz #63) → 打印错误 → 返回
0xabbfc.. 成功仅 debug 打印
```

事实：
- **参数解析**：只跳过前导 `0x20` 空格，其余原样；**不校验、不 trim、不拒绝**。`len==1`、字符 ∈{0,1} 的检查不存在。
- **长度**：写入前 25 字符前缀 + 拼接参数，`DestMax=0x100` → 最终字符串最长为 0xff 字符（含 NUL 在栈内，但写变量时 DataSize=strlen，**不含 NUL**），参数最多约 230 字符。超长时 `AsciiStrnCatS` 截断/返回 BUFFER_TOO_SMALL，但返回值被忽略——**仍写已截断内容，无栈溢出**。
- **无参数为何写空值**：0xabb7c **完全不读旧 `GpuConfiguration`**；无参时 `arg=""`，`strlen(arg)=0`，`AsciiStrnCatS` 不变，`len=25`，直接 `SetVariable(...,25," msm_kgsl.preempt_enable=")`。即变量内容从“1”被覆盖为“空值”。这与 docs/34 实测（15:12 无参调用→后续启动 `/proc/cmdline` 出现 `msm_kgsl.preempt_enable=`→msm_kgsl.ko 加载失败崩溃循环）逐条对应。
- **变量属性**：GUID 字节 `2b 8c 2f 88 46 96 5f 43 8d e5 f2 08 ff 80 c1 bd` = `{882f8c2b-9646-435f-8de5-f208ff80c1bd}`（Qcom token space）；Attributes=7（NV|BS|RT），跨重启持久。
- **触发输入形态**：`fastboot oem set-gpu-preemption <任意ASCII>`；因值原样拼入 cmdline，值中带空格即可附带任意内核参数，例如 `1 androidboot.selinux=permissive` → cmdline 中出现 `msm_kgsl.preempt_enable=1 androidboot.selinux=permissive`（即参数注入，最大约 230 字节）。是否足以绕过 verity/启动校验 **未知**（纯 cmdline 注入，未验证下游消费；仅可改变内核参数/msm_kgsl 模块参数）。
- **其它 bug**：无格式串（日志用固定格式+固定串）、无堆分配、无指针解引用来自参数。**结论：无内存破坏；可利用性=持久任意内核 cmdline token 注入（中）+ 空值拒绝服务（已实证）。**

### 1.3 `0xaba70` · `oem set-hw-fence-value`（同构，强烈注意）

```
copy(prefix @0xd4090 " msm_hw_fence.enable=", buf@sp+8, 0x100)
跳过前导空格; AsciiStrnCatS(buf,0x100,arg,len)
SetVariable("HwFenceConfiguration" @0xc9dd8, &GUID@0xd4530, 7, strlen(buf), buf)
```
与 GPU 完全相同：无 0/1 校验、最长 0xff、无旧值读取、无参即写空值。被 UpdateCmdLine 0x34c18 读取并拼入 cmdline；`HwFenceConfiguration` getter（0x38050）同样**未复位** DataSize 0xd5200。**这是 CVE-2026-24087 补丁②在 OS4 镜像里另一处未覆盖点（推断：上游提交只改了 Gpu 路径）。**

### 1.4 `0xab700` · `oem select-display-panel`

伪代码：

```
bufA[0x100] @ sp+0x118 ; bufB[0x100] @ sp+0x18 ; 均 memset 0
arg=x0; 跳过前导空格；遇到 ':' 置 w20=1
if (w20) { LocateProtocol(GUID@0xd4880); 
           若有协议: GetVariable("DisplayPanelOverride", bufB, &size)  // +0x30
           否则: gRT->GetVariable("DisplayPanelOverride"@0xc98c8, &GUID, NULL, &size, bufB)
           size 初始 0x100；EFI_NOT_FOUND 视作空；其它错误→失败 }
if (ok && size!=0 && size+strlen(arg) <= 0xff)
    AsciiStrnCatS(bufA, 0x100, bufB, size);          // 先放旧值
AsciiStrnCatS(bufA, 0x100, arg, strlen(arg));        // 再拼新参数（0xafb30）
len = strlen(bufA);
SetVariable("DisplayPanelOverride", &GUID, 7, len, bufA)   // 或协议 +0x28
```

事实/判断：
- **参数解析**：只处理前导空格与 `:` 前缀触发读旧值，其余原样拼接。没有空参检查、NUL 终止检查、字符白名单（CVE-2026-24091 补丁新增的三项均不存在）、拼接长度显式校验（只有 `size+argLen<=0xff` 这一隐含截断保护）。
- **长度/溢出**：两个 0x100 栈缓冲、`DestMax=0x100`；实测总长 ≤0xff；`GetVariable` 的 DataSize 初始 0x100，变量 ≤0x100。**未发现栈/堆溢出**。`size` 来自 GetVariable 回写，若 >0x100 则走出错分支不拼。
- **副作用**：**读-改-写累积**：多次调用把新参数追加到旧 `DisplayPanelOverride` 之后（最多 255 字符），无分隔符；写回同一 GUID `{882f8c2b-…}`、属性 7、无 NUL 的 DataSize=strlen。无参数调用：跳过拼接，仍把旧值（或空串）写回（无参实测 OKAY）。
- **消费方**：本 ABL 内 `DisplayPanelOverride` 的引用只有 handler 自身（0xab800/0xab970 与其 GetVariable 封装 0xafc18）；`DisplayPanelConfiguration` 的引用只有 getter 0x37f10（0x34b10），**ABL 内没有写 `DisplayPanelConfiguration` 的代码** → 极可能由 另一模块（LinuxLoader.efi / UEFI 显示驱动）由 Override 派生后写入、再被 UpdateCmdLine 拼入 cmdline（**推断，未验证**）。因此该变量可影响显示配置/启动 cmdline（通过第二变量，未知格式），但**不是任意写**。
- **可利用性**：当前只见“持久可写 255 字节配置串 + 潜在派生 cmdline 注入”，没有信息泄露或越界。真风险取决于 `DisplayPanelConfiguration` 的写入者与格式（未分析）。

### 1.5 Getter `0x37f10`（DisplayPanelConfiguration）与 `0x38190`（GpuConfiguration）及 `0x38050`（HwFenceConfiguration）

```
0x37f10: gRT->GetVariable("DisplayPanelConfiguration"@0xc9850, &GUID@0xd4530, NULL,
                          &0xd51f8/*init 0x200*/, 0xe92b8/*buf 0x200*/)
0x38050: gRT->GetVariable("HwFenceConfiguration"@0xc9dd8, &GUID, NULL,
                          &0xd5200/*init 0x100*/, 0xe94b8/*buf 0x100*/)
0x38190: gRT->GetVariable("GpuConfiguration"@0xc9d58, &GUID, NULL,
                          &0xd5208/*init 0x100*/, 0xe95d8/*buf 0x100*/)
```
- 三者都**没有在调用前把 DataSize 复位**；DataSize 是 `.data` 静态变量（0xd51f8 / 0xd5200 / 0xd5208）。
- 标志：`0xd5208`/`0xd51f8` 交叉引用仅各 1 处（就是 Getter 里）；缓冲本身 `0xe95d8`/`0xe92b8` 另被 0x36d88/0x36da0 取出指针存进参数结构（供后续阶段读 cmdline 缓冲）。
- 0x37f10 失败时不清缓冲且调用点（0x34b10）**不检查状态**；0x38190 返回 EFI_STATUS，调用点 0x34e34 `cbnz` 非零则跳过 Gpu token；0x38050 返回状态，0x34c18 同样不检查。

### 1.6 `UpdateCmdLine` 0x323c0 中的使用与溢出判定

- 函数起点 0x323c0（`stp x29,x30; sub sp,#0xf50`）；唯一 `bl` 调用点 **0x8e84**（在启动函数 0x72a0 内），参数含栈传递的长度上限 `[sp+0xf60]`。
- 三个变量 token 的构建流程完全同构：`Getter → strlen(buf) → 0x31d30(buf,len,cap) 判定 → 0x31c00(flag, buf, 0, curCmdline, len, 0)`。0x31c00 内部经 0x31b30 用 Boot Services 分配 `len+2` 字节新缓冲并拷贝（0x46f4 memcpy），再 0x31a70 计算长度。**输出缓冲是动态分配的，不是固定栈数组**。
- DataSize 残留的真实后果（推断，基于 EDK2 `GetVariable` 语义）：
  1. 第一次成功读后 *DataSize=L1。若同一 ABL 运行中变量长度变为 L2>L1，第二次 GetVariable 返回 `EFI_BUFFER_TOO_SMALL` 并回写 *DataSize=L2，不写缓冲：Gpu 路径跳过该 token；Display 路径仍拿旧缓冲做 strlen（无新数据）。
  2. 若 L2<L1 且变量数据无 NUL（Gpu/HwFence handler 正是 DataSize=strlen 写入），GetVariable 只覆盖前 L2 字节，后面 L1−L2 字节的老内容仍在，`strlen` 会把旧尾部一起算进 token → cmdline 里出现旧值残留（信息泄露仅限于 ABL 此前写入的配置串，非机密）。
  3. 若变量长度恰好等于缓冲上限且无 NUL（Gpu/HwFence 0x100，Display 0x200），`strlen` 会越过缓冲读进相邻 BSS（0xe94b8/0xe95d8/0xe96d8…），把相邻数据拼进 cmdline；但 Gpu/HwFence handler 的 0x100 栈缓冲强制 NUL，数据最长 0xff < 0x100，**首读安全**；Display 变量由外部模块写入，长度/终止不可知。
  4. GetVariable 侧复制量由 *DataSize 限制，**不可能写溢出**；0x31c00 也按 strlen 长度分配，**不可能因长度偏差溢出**。
- **触发条件总结**：需要同一 ABL 运行时 `UpdateCmdLine` 被调用两次且同一变量在两次之间长度改变。当前静态仅见 0x72a0→0x8e84 一次；0x72a0 是否会在 slot 回退/重试中被二次调用未追踪（**未知**）。fastboot 下写变量发生在进入启动函数之前，首读 DataSize=初值 0x100/0x200，不触发。**因此“CVE-2026-24087 ② 缺失复位”在本机是强代码匹配，但尚无证据形成可控内存破坏或任意地址写；控制流目标（返回地址/函数指针）不可达。**
- 0x83e34 的 `cbz x19`（0x83e6c）异常：该函数把调用者 x19 当隐式第 7 参数（0x83e34 入口未从参数寄存器赋值 x19），而 0x782bc 调用点 x19=当前解锁态(w19)；按静态字面锁定态应为 0 导致早期返回。但 logfs 实测锁定态下确实打印了 `verify failed, do nothing in lock!`（需要走到 0x78430/0x78464），说明“secure 读”实际成功。**此寄存器传递异常/真实运行时 x19 来源未知**，不影响总体分支结论（实测支持“读成功→验签失败→锁态忽略”）。

---

## 2. 变量写入与其它状态（问题 2）

- Handler 写变量一览（均 GUID `{882f8c2b-9646-435f-8de5-f208ff80c1bd}`，Attributes=7）：
  | handler | 变量名 (UTF-16 RVA) | 数据形态/上限 | 备注 |
  |---|---|---|---|
  | 0xabb7c set-gpu-preemption | GpuConfiguration (0xc9d58) | `" msm_kgsl.preempt_enable="+arg`，≤0xff | UpdateCmdLine 0x34e30 → cmdline |
  | 0xaba70 set-hw-fence-value | HwFenceConfiguration (0xc9dd8) | `" msm_hw_fence.enable="+arg`，≤0xff | UpdateCmdLine 0x34c18 → cmdline |
  | 0xab700 select-display-panel | DisplayPanelOverride (0xc98c8) | 旧值+arg，≤0xff | ABL 内无其它读者；消费链未知 |
  | （非 handler）getter 0x37f10 | DisplayPanelConfiguration (0xc9850) | 0x200 | ABL 内无写者；UpdateCmdLine 0x34b10 |
- 没有发现“任意地址写”：三个 handler 都只调用 `SetVariable` 写固定变量，目标地址固定。
- 无信息泄露原语（无格式化字符串，`%` 不会被当作格式——日志前缀固定、参数仅作为字符串拼进变量/日志参数）。
- 启动 cmdline 影响：Gpu/HwFence handler 可注入带空格的内核参数（~230/230 字符）；DisplayPanelOverride 是否派生进 cmdline 取决于外部模块（未知）。
- 解锁状态相关位：`devinfo[0x0d]/[0x0e]`（0xea000+0xc3d/c3e）只由 0x41ae0 写；写者只有 0xa8fc4（经 0x41ae0）与 0xa9480（清）；fastboot 这两个 handler 不具备改写能力。

---

## 3. 解锁鉴权路径（问题 3 + seed_token/unlock2/AT/clear/save）

### 3.1 入口与变量语义

- `0xa8fc4` = `vivo_bsp unlock_vivo`（命令表 0xd3d80→0xd3d88 指向它）；`0xaca4c` = `bbk unlock_vivo`；`0xa9480` = `vivo_bsp lock_vivo`；`0xacabc` = `bbk lock_vivo`。
- `0xa8fc4` 逻辑：
  1. `0xa8c64(buf=0xf575a, size=w19, keySet="hedgehog")`：要求 size>0x200；`strcmp("hedgehog")` 命中→记录/key 名 `"unlock"`@0xc909e，`"chocolate"` 命中→`"edl"`@0xba8ef；尾调 `0x831a4(name, buf, size)`；非 0 返回→打印 `" check Signature Fail"`（0xbcb3c）+ `"fastboot unlock check Signature fail...ret = %d"`（0xc3b93），返回失败。**实测 `vivo_bsp unlock_vivo` 即在此失败**（RSA 外接口）。
  2. `0x15e90()`：通过 vivoHardwareVersion 协议取 `SecureBootStatus`（MMIO 0x221c8604，实测日志 reg=0x30 → 真）。**若为 0 → 跳 0xa940c（跳过下述“secure 记录”第二道校验；第一道 RSA 已在第 1 步完成，不是免签）**。
  3. 第二道（SecureBootStatus 为真）：size>0x200；`0xa5a88("secure"@0xc9dba,&rec,&h)` 找命名记录 `secure`（**记录**，非分区）；`0x21070(rec)` 取记录长度，要求 ≥ size；分配 0x800 → `0xaf9bc` 读 **secure 分区 0x400 字节**（经 0x83e34 到 `buf+0`，此处 x19=buffer 满足其非空检查）→ 把 fastboot 数据拷到 `buf+0x400`（`0x46f4`，长度=size）→ `0x15950(rec, h, 0, size+0x400, buf)`（内部 0x15070 为签名验证）→ 0 为通过。
     - **潜在越界点（未验证）**：拷贝目标是 0x800 字节池缓冲，偏移 +0x400，长度 size（w19 来自 fastboot 入参，只校验 >0x200），上限只受“记录长度 ≥ size”约束。若 `secure` 记录长度 S 可 >0x400 且 fastboot 可令 size ∈ (0x400,S]，则 memcpy 会把 `size` 字节写到 0x800 缓冲的 +0x400 之后 → 堆溢出。S 的实际值/可控性未知（安全记录可能仅 0x400）；`secure` 分区全 0 也意味着 0x15950 后续会失败。
  4. 通过后 `0xa940c`: `if (0x41200()==0 && [0xe9cd8]==0) { 0x41ae0(0,1); 0x41ae0(1,1); }` → 写 devinfo[0x0d]=[0x0e]=1；`[0xeb8f8]=[0xeb8f9]=1`（运行时标志）；打印 `"save unlock auth end"`（0xc0c56）。**这就是解锁状态唯一入口。**
- `0xaca4c`（bbk unlock_vivo）：只读 `0x41200`（已解锁→打印空串返回）否则读 `[0xe9cd8]`：非零→打印 `"unlock device in AT mode!"`@0xc2fad；为零→打印 `" unclock fail."`@0xc4a0c 返回失败（实测 FAIL unclock fail.）。**不写任何状态**；“AT mode!”仅是日志分支，`0xe9cd8` 在 .text 中只有 4 个读取点（0x2d518、0x6cd84、0xa941c、0xaca7c），未发现随 fastboot 命令写入它。
- `0xa9480` (`vivo_bsp lock_vivo`)：`0x15e90()`→若为真调用 `0xa8d60`（清解锁授权，失败打印 “clear auth failed!”），打印 `"clear unlock auth end"`；随后 `if (0x41200()!=0) { 0x41ae0(0,0); 0x41ae0(1,0); }` 清 devinfo[0x0d]/[0x0e]，并清 0xeb8f8/8f9。锁定态下 `0x41200()==0` → 不写 devinfo，所以实测 `lock_vivo OKAY` 后 devinfo sha 不变，**符合**。

### 3.2 `0xa8d60` = “clear unlock auth”（不是纯 RSA 验签）

- `0xa5a88("secure"@0xc9dba, &rec@sp+0x10, &h@sp+8)` 找记录 `secure`；非空才算。
- `0x21070(rec)`（记录长度）必须 >0x3ff（否则 “PartitionSize is not enough %d”）。
- 分配 0x800 池缓冲；`0xaf9bc` 尾调 `0x83e34(0,"secure",0,0x400,buf,&out)` 读 **secure 分区** 0x400 字节；`[sp]==0x400`。
- `0x15950(rec, h, 0, 0x800, buf)` → 0x15070（RSA/签名验证）；成功→打印 debug→返回 **0**（`w20=0`）；失败→返回 -1。
- 作用：在“锁定态但 auth 状态未清”（0x7c41c 后的 debug 打印）时把残留授权清掉/确认；在 lock_vivo 里作为前置。**它不写 devinfo，也不解锁。**

### 3.3 `check_device_unlock_auth` 0x781c4 完整分支（结论）

见 §0 第 3 条；分支矩阵：

| w19=当前解锁态 | w21=unlock2 验签结果 | 行为 |
|---|---|---|
| 0（锁） | 失败(非0) | 打印 “verify failed, do nothing in lock!” → 清 w21=0 → 继续启动（**实测**） |
| 0（锁） | 成功(0) | 调 0xa8d60 clear auth；成功→继续启动（仍锁）；失败→打印 “clear auth failed!”，w21=1，但 w19=0 故仍继续 |
| 1（解锁） | 成功(0) | 打印 “verify pass in unlock!” → 继续启动 |
| 1（解锁） | 失败(非0) | 打印 “verify fail! rebooting the device to bootloader, ret:%d”(0xb16c4) → `0x1ec90` 复位/重启到 bootloader；w21=1 → 0x78568 打印 “device is unlock,do not allow boot!”(0xb231c) 并 0x19bc 断言 |
| 任意 | seed_token 失败(0x82d10 非0) | w21=1 → 若 w19=1 → “device is unlock,do not allow boot!”；w19=0 忽略 |
| 任意 | secure 读失败 | w21=1 → 同上（w19=1 拒绝，w19=0 继续） |

因此：**只改 devinfo 两字节 → w19=1、w21≠0 → 拒绝启动**（与 docs/26、32 及历史实测一致）。`seed_token` 由 `0x82d10("unlock", buf, 0x200)` 生成：查记录 `unlock`（0x83058，寄存器表 0xd9000+0x560，项步长 0x68，匹配接口 +0x20），再拼 `emmcid=` + ID（0x5ec3c/0x5ee18 输出）+`&extra=`+…+`&key=`+记录数据+`&op=`+…+`&seed=`+…+`&ver=`+`Alpha0`（0xb6a54/0xb5427/0xc0ade/0xb3b6e/0xb78ae/0xb5dec/0xc1fe2）。任一字符串/记录缺失→返回非 0（0x82d10 的返回码），随后置 w21=1。
- `0x831a4(name, buf, len)`：先 `0x83058(name, …)` 查记录（“unlock2”/“unlock”/“edl”）；要求 len>0x200，取 `n=len-0x200` 字节前缀（seed_token）与后 0x200 字节 ASCII 十六进制（解码成 0x100 字节，0x83250 循环：每 2 字符一字节）放入 sp+0xe0；再调 0x5ec3c/0x1cfe0/0x71fc8/0x720e4/0x7220c/0x83788 做摘要/签名比对；返回 0=通过。**它是对命名记录（`unlock2`等）所带密钥/数据的密码学验证，非可伪造分支；具体算法/密钥格式未逐行还原（未知）。**
- `secure` 分区内容需求：`seed_token`（长度随设备标识变化）+ 0x200 个十六进制字符签名，总长需等于 `len(seed_token)+0x200`。当前设备 `secure` 分区全 0 → 验签必失败（与日志一致）。

### 3.4 其它名称/分支

- `0x82d10` 的 `*_dp` 变体（`seed_token_for_dp`、`makedp seed_token_for_dp`）与“AT mode!”独立串在 .text 无直接 xref → 死字符串/未编译路径（`AT mode!` 真用到的串在 0xc2fad，有 ref 0xaca90）。
- `IsAllowUnlock`：0xa88f8 查记录 `frp`（0xc90ae8）→ 读记录数据，末字节 `&1` → 写 `[0xf5000+0x1e8]`（0xa8a44）→ 日志 “IsAllowUnlock is %d”（0xa8954）。在三个解锁/锁定函数中均无引用；未发现作为门禁。语义/写入者 **未知**。
- 解锁是否可由“记录存储被改”绕过：若攻击者能改写记录 `unlock2`（公钥/摘要）或 `secure` 分区内容并让 `seed_token` 匹配，则可绕过。但 record 存储的运行时后端（uefivarstore vs RPMB/其他）与写保护未确认；fastboot 锁态无写分区能力（flash/erase 受限）。**属未知/需设备侧验证。**

---

## 4. 可执行攻击面与优先级（问题 4）

命令表（0xd3c50–0xd3ec8，每项 16 字节 `{name_ptr, handler_ptr}`）：

| 命令 | handler | 备注/初判 |
|---|---|---|
| flash: / erase: / set_active | 0xa9b7c / 0xab00c / 0xa6da4 | 锁态拒绝（实测 flash 报 Lock State）；未逐行审计 |
| flashing get_unlock_ability | 0xab434 | 返回 1；只读 |
| oem enable/disable-charger-screen | 0xab488 / 0xab510 | 未审计 |
| oem off-mode-charge | 0xab598 | 未审计 |
| oem select-display-panel | 0xab700 | 见 §1.4；持久变量累积 |
| oem set-hw-fence-value | 0xaba70 | **同 GPU 注入缺陷**（高关注） |
| oem set-gpu-preemption | 0xabb7c | 见 §1.2；已实证副作用 |
| oem device-info | 0xabc88 | 只读（unlocked:false 已实测） |
| reboot / reboot-bootloader | 0xabd7c / 0xabdf0 | 未审计 |
| getvar: / download: | 0xabe68 / 0xac104 | USB 协议/缓冲解析：**值得静态审计**（未覆盖） |
| oem audio-framework / bspdebug | 0xac358 / 0xac3b8 | 未审计（bspdebug 重复两项） |
| getid / getcpuid | 0xac4b0 / 0xac768 | 未审计 |
| vivo_bsp unlock_vivo | 0xa8fc4 | 见 §3.1（RSA 双闸；size/记录长度拷贝点待查） |
| bbk unlock_vivo | 0xaca4c | 只读状态+日志 |
| vivo_bsp lock_vivo / bbk lock_vivo | 0xa9480 / 0xacabc | 清解锁/只清理内存状态 |
| oem product-model / op-entry / optr-flag / device-imei / device-oemname / device-name / device-id / ufs-id / device-sdk | 0xacb00/0xacb50/0xacbdc/0xacc2c/0xacc7c/0xacccc/0xace10/0xacf34/0xad0a0 | 多为信息/变量读写；op-entry/optr-flag 可能写变量（**未审计，建议优先**） |
| oem update-app | 0xad21c | 可能涉及分区/文件写，未审计（建议） |
| oem getinfo / get-info | 0xad3b8 / 0xadc80 | 未审计 |
| oem reboot-edl | 0xadd98 | 见字符串 “device is unlocked , rebooting edl”（0xc5509，xref 0xaddc8）；进入 EDL 前置条件审计价值中 |
| oem overlay_cfg / overlay_efs | 0xadf40 / 0xae12c | 可能读写分区/EFS，**优先** |
| oem memtest | 0xae2d0 | 未审计 |

**可行性排序建议（离线）**：
1. `oem update-app`(0xad21c)、`oem overlay_cfg`(0xadf40)、`oem overlay_efs`(0xae12c)：涉写盘/文件，最可能出锁态写或路径穿越类缺陷。
2. `oem op-entry`(0xacb50)、`oem optr-flag`(0xacbdc)：疑似直接写 UEFI 变量，若变量名/数据可控则可能接入启动链。
3. `download:`(0xac104)/`getvar:`(0xabe68) 与 USB 协议解析（fastboot 字符串/NUL/参数长度），以及 `flash:`/`erase:` 锁态检查本身。
4. CVE 24087/24091 两个 handler 的“变量→cmdline 注入”可利用性（cmdline 参数伪造）与 `oem set-hw-fence-value` 未修复点。
5. `vivo_bsp unlock_vivo` 的 `buf+0x400` 拷贝长度与 `secure` 记录长度关系（若记录长度 >0x400 可成堆溢出，需先确认记录实际长度）。
6. `oem reboot-edl` 的解锁前置判断（`0xadd98` 附近）与 `misc`/BCB（`bootonce-bootloader` 等）路径——属 ABL 启动流程，未在本 PE 命令表内找到 `boot-recovery` 命令，BCB 解析函数未审计。
7. `select-display-panel` 的 `DisplayPanelConfiguration` 真正写入者（在 LinuxLoader.efi/其他模块，不在本 PE）。

---

## 5. 下一步可验证实验（不连设备、只读）

| 编号 | 实验 | 方法/风险 | 可回退性 |
|---|---|---|---|
| E1 | 追踪 0x72a0（启动函数）调用点与循环，确认 UpdateCmdLine 是否可能一次启动多次调用（决定 CVE-24087② 触发条件） | 纯静态；补全 `0x8e84` 上层调用图与 slot 回退路径 | 不需要 |
| E2 | 审计 0xacb50/0xacbdc/0xad21c/0xadf40/0xae12c/0xadd98 写变量/写分区目标 | 纯静态；列出每个 handler 的 SetVariable/WriteBlocks 目标与长度约束 | 不需要 |
| E3 | 在 UEFI/LinuxLoader 模块中找 `DisplayPanelConfiguration` 写入者与 `DisplayPanelOverride` 读者，确认派生格式与是否有 NUL/长度约束 | 对 `out/uefi_unpack/*.efi`、`out/abl-os4/linuxloader.dis`(如存在) 做字符串/交叉引用 | 不需要 |
| E4 | 记录存储后端溯源：`0x83058`/`0xa5a88` 的句柄表初始化 → VariableDxe 协议（GUID fe2555be…）→ 实际后端（uefivarstore/RPMB） | 静态；对比 `out/uefi_unpack` 的 VariableDxe 与设备 dump 的变量索引 | 不需要 |
| E5 | 精确算出 `secure` 记录长度 S 与该记录读取实现（0x21070 返回的来源）；评估 0xa919c 的 `memcpy(buf+0x400, in, w19)` 在 w19∈(0x400,S] 是否溢出 0x800 缓冲 | 静态；必要时用 Unicorn 模拟 0xa90d0–0xa91c4（只读本地 PE，无设备） | 不需要 |
| E6 | 用 Unicorn 对 0xabb7c/0xab700/0xaba70 做参数 fuzz，确认 0x3c70 截断语义与所有分支无越界 | 本地模拟；仅 PE 加载，不改镜像 | 不需要 |
| E7 | 分析 `0xe9cd8`（AT mode 标志）的写入者（基址寄存器间接写未被直接扫描覆盖），确定其来源与是否与 `devinfo` 联动 | 纯静态 | 不需要 |

> 以上均不涉及设备写入；绝不将任何“变量注入/改 devinfo/改 secure 分区”的方案在真机执行，除非单独评审并有分区级备份与恢复链（`secure` 全 0、锁态 flash 受限、uefivarstore 写坏风险高）。

## 6. 未知/未完成项

- `0x83e34` 的隐式 x19 参数异常的真正寄存器来源（与 logfs 实测的读成功之间的差异）未解。
- `UpdateCmdLine` 在单个 ABL boot 中是否会被多次调用（0x72a0 的调用/重试结构未完全追踪）。
- `DisplayPanelConfiguration` 的写入者、`DisplayPanelOverride` 的下游消费者（不在本 PE）。
- `unlock`/`unlock2`/`secure` 记录的物理后端（uefivarstore/RPMB/其他）及记录长度 S 的真实值。
- `0x831a4` 的签名算法、期望公钥格式、`seed_token` 各字段精确来源未逐行还原。
- `0xaca4c`/`0xaca70` 等打印函数的返回码语义（fastboot 为何把 “ unclock fail.” 判为 FAIL）未验证。
- 除已审计的 4 个 handler 外，其余命令（尤其 update-app/overlay/op-entry/optr-flag）均未展开。
- 所有运行时事实（SecureBootStatus 0x30、secure 全 0、frp 记录 40 字节随机、uefivarstore 无 unlock 记录）来自既有设备 dump/log，本报告未新增设备侧验证。
