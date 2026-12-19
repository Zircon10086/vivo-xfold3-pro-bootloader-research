# 36 · QcomBds 启动控制流与变量路径静态分析

> 范围：仅离线静态分析，未连接设备、未改源码。分析对象：
> `out/uefi_unpack/pe_root_56180_gz0_8_342528_8.efi`（QcomBds，ImageBase=0，PE Entry RVA=0x1000）
> 与 `out/uefi_unpack/pe_root_56180_gz0_8_c3a18_8.efi`（VariableDxe，PE Entry RVA=0x1000）。
> 地址均为文件内 RVA（因 ImageBase=0，RVA=VA）。旧文档 docs/32 §3.5.1 的地址已复核，下面标注了修正点。

## 0. 结论先行

1. **QcomBds 的 PE 入口是 0x1000，不是 0x2034。** 0x1000 是 EDK2/Qualcomm 驱动的公共入口包装，依次调用 0x10ec、0x1148；0x1148→0x1230 初始化全局 `gImageHandle/gST/gBS`（0xdae0 存到 0x1d8e0/0x1d8e8/0x1d8f0），再经 0x15e4→0x2564 安装 `gEfiBdsArchProtocolGuid`（665e3ff6-46cc-11d4-9a38-0090273fc14d）等协议，接口结构里的回调指针就是 **0x2030/0x2034**。所以 0x2034 是 BDS 主函数，由 BDS Arch Protocol 回调进入，而不是 PE 入口。
2. **正常启动中，LinuxLoader 的加载点在 0x2034 的开头一次调用里，位于 BootNext/BootOrder 代码之前。**
   0x2034 在 0x2114 调 0x1e18；0x1e18 在 0x1f0c 调 0x6880。0x6880 依次尝试：
   `DefaultChargerApp`（0x68c0）→ 若不存在则 `DefaultBDSBootApp`（0x68ec）→ 通过 0x14c84 从固件卷（FV GUID）里直接 `LoadImage + StartImage` 启动镜像。
   `DefaultBDSBootApp` 的目标 FV GUID 是 `046fae99-cf2e-49ed-a6a8-a1488b7e80d3`（0x1d118）；该 FV 内含 `LinuxLoader`（已在 `out/abl-os4/lzma_fv0__48_0.bin` 与 `out/uefi_unpack/gz_root_56180_0.bin` 中查到）。设备 logfs 里 `BDS Entry` 后紧接着 `Run LinuxLoader@...`，与该路径吻合。
   因此 **BootNext/BootOrder 循环（0x21c0 之后）在正常启动中很可能根本没执行到**；LinuxLoader 一旦 StartImage 不返回，0x2114 之后的代码都不会回来。
3. **BootNext 代码本身没有专门的“flag 绕过”**；是否到达它取决于前面的默认应用路径是否已经启动并接管。触发条件：0x6880 读不到 DefaultChargerApp/DefaultBDSBootApp（返回 EFI_NOT_FOUND），或启动器返回失败，并且 AttemptUSBFirst/热键分支未抢先启动；同时 BootNext 必须能被 gRT->GetVariable 读到。
4. **BDS 读标准 Boot 变量的路径是 gRT（`EFI_RUNTIME_SERVICES`），而 VariableDxe 覆盖出来的 gRT->GetVariable/SetVariable 实际通过 SCM 协议调用 TEE 里的 `qcom.tz.uefisecapp`（QTEE）**，不是直接读 `uefivarstore` 分区。证据：
   - QcomBds 的 0x3bfc 包装把 GUID 强制设为 `gEfiGlobalVariableGuid`（0x1d0c8 = 8be4df61-93ca-11d2-aa0d-00e098032b8c），再调用 `[0x1d988]+0x48`；`[0x1d988]` 由 0x133f4 初始化成 `gST->RuntimeServices`（0x133fc `ldr x8,[x1,#0x58]`）。
   - VariableDxe（c3a18）在 0x27fc-0x2848 把 gRT 的函数表写成自己的实现：GetVariable（+0x48）=0x18f0、GetNextVariableName（+0x50）=0x1a30、SetVariable（+0x58）=0x1b20、QueryVariableInfo（+0x80）=0x1c70。
   - 0x18f0→0x3250 的 GetVariable 实现，在 0x3464-0x3494 取 `[0xd3b8]` 对象并调 `[obj+0x28]`，`w1=6`（读命令）。`[0xd3b8]` 由 0x3058 通过 gBS->LocateProtocol 取得，GUID 是 0xd1b8 = **77ed108d-8524-4b8b-9d2e-34987aecb9c1**。0x2fb0→0x30f0-0x3120 用同一对象+0x28、命令 3、参数 `"qcom.tz.uefisecapp"` 取 App ID（失败字符串在 0xa4f1）。
   - VariableDxe 字符串：`ScmCmdVar.c`（0xa4e5）、`ScmSlowsyscall() failed`（0xa51b）、`qcom.tz.uefisecapp`（0xa4d2）、`Failed to retrieve App ID for uefisecapp`（0xa4f1）。
   **推断（高置信）**：BDS 用 gRT 读写的 `BootNext/BootOrder/Boot####`（8be4df61 组）实际落在 TZ/uefisecapp 的变量库（持久化在 RPMB，参见下方外部旁证），不会看到写进 `uefivarstore` 分区的同名变量。这解释了 P0-4：重启后 BootNext 仍在、无 BootCurrent、无 BDS 消费痕迹。
5. **GpuConfiguration 能生效而 BootNext 不生效，是两条不同的变量读取路径**：
   - `GpuConfiguration`（Qualcomm 变量组 882f8c2b-9646-435f-8de5-f208ff80c1bd）是 ABL/Qualcomm 侧直接读取 `uefivarstore` 的变量，所以改镜像有效；
   - BDS 的 `BootNext/BootOrder` 走 gRT→VariableDxe→SCM→uefisecapp，不读 `uefivarstore`，所以改镜像无效。
   - 另外，BDS 读 `DefaultBDSBootApp/DefaultChargerApp/LoadAutoImageInPILFlag/EnablePXE` 用的是另一个自定义变量协议（`[0x1d880]`，GUID `bedaeabc-5e70-4d66-9733-213d072b9d04`，方法表 +0x8/+0x10/+0x18/+0x20），不走 gRT。四个设备 dump 的 `uefivarstore` 中都搜不到 `DefaultBDSBootApp` 等 UTF-16 名称（0 次），但每次启动都能成功取到并加载 LinuxLoader → **该自定义协议的底层存储也不是 `uefivarstore` 的普通文本变量（或返回内置默认值）**；具体 provider / 存储后端本轮未定位，标为未知。
6. **Q4 的 enumeration 结论要修正**：`Enumerating all boot options` 的调用点 0x1a50（category=0）只在 0x2364（AttemptUSBFirst 或热键启动模式）的循环里被调；0x2314 的普通兜底调 0x1d68(1,0,0)，对应 category=1 的 “Enumerating removable boot options..”。正常启动若先走 DefaultBDSBootApp 路径，则两处枚举都不会执行。**P0-3 的“qmcs 上的 EFI 未被枚举”不能直接证明 BDS/PartitionDxe 不枚举非 ESP 分区**，因为这次启动很可能根本没走到枚举代码。

---

## 1. 入口、0x2034 与正常启动控制流

### 1.1 PE 入口（事实）

- `pe_root_56180_gz0_8_342528_8.efi`：Machine=0xaa64，ImageBase=0，`AddressOfEntryPoint=0x1000`，Subsystem=11（EFI application），SizeOfImage=0x1f000；无导入表（UEFI 驱动）。
- 0x1000：检查 `x1`（SystemTable）签名 `"IBI"`，在 ConfigurationTable 里按 GUID 查找并把结果保存；然后 `bl 0x10ec`（取/初始化栈保护值到 0x1d000）并 `b 0x1148`。
- 0x1148：调用 0x1230（保存 gImageHandle/gST/gBS 到 0x1d8e0/0x1d8e8/0x1d8f0；0xdae0 处 `str x1,[0x1d8e8]`、`ldr x8,[x1,#0x60]; str x8,[0x1d8f0]`），随后调用 0x15e4 → 0x2564。
- 0x2564：在 0x25d4 调 `gBS+0x148`（InstallMultipleProtocolInterfaces），安装 GUID 0x1d218 = `665e3ff6-46cc-11d4-9a38-0090273fc14d`（BdsArchProtocol），其接口数据 0x1d428 的首指针即 `0x2030`；在 0x2624 再装 GUID 0x1d268 = `d874d61a-4b87-7608-a00f-58add7052530`。因此 **0x2034（含 0x2030 函数前导 `sub sp`）是 BdsArchProtocol 的入口回调，不是 PE EntryPoint**。

### 1.2 0x2034 主函数的执行顺序（事实 + 标注）

| RVA | 行为 |
|---|---|
| 0x2054 / 0x9d88 | 打印 `BDS Entry [%5d]`（字符串 0x1692f）与 Boot Cycle |
| 0x2114 | `bl 0x1e18(&sp+0x14)`：平台初始化；0x1f0c 调 0x6880（默认应用/充电应用加载，见 §2） |
| 0x2148-0x2174 | 通过 gRT->GetVariable 读 `AttemptUSBFirst`（字符串 0x16b12），GUID=0x1d038=`77fa9abd-0359-4d32-bd60-28f4e78f784b`，1 字节 |
| 0x21ac | 若 `[sp+0x14]==1` 或 AttemptUSBFirst 非 0 → `bl 0x2364`（§5，USB/可移动启动延迟循环） |
| 0x21c0-0x21dc | 读 `BootNext`（0x16b4a），经 0x3bfc 把 GUID 换成 0x1d0c8=gEfiGlobalVariableGuid；读取前把 size 设为 2 |
| 0x21f0 | 要求 `BootNextSize==2`，否则 0x2348 断言（字符串 0x16a4f） |
| 0x220c | `gRT->SetVariable("BootNext", global, NV|BS(6), 0, NULL)` 删除 |
| 0x2224-0x2250 | 把 BootNext 的 2 字节值格式化成 `Boot%04X`（0x16b5c），并写 `BootCurrent`（0x16b6e）2 字节 |
| 0x2268 | `bl 0x2688(Boot%04X 字符串)`：0xd99c 查找选项 → 0x13828 → 0x2728（写 BootCurrent、0xd408 调起） |
| 0x22bc | 再删一次 BootCurrent |
| 0x22e4 | `bl 0x27c4` 读 `BootOrder`（0x16bc0）；成功则 0x18c8 遍历 BootOrder，成功路径后在 0x22f8 仍走到 0x230c 打印 `[QcomBds] BootOrder failed`（0x16951） |
| 0x2304 | BootOrder 读取失败打印 `[QcomBds] BootOrder not found`（0x1696c） |
| 0x2314-0x2320 | 兜底 `w0=1,w1=0,w2=0` 调 0x1d68 → 0x1a50(category=1 可移动启动选项枚举) → 0x18c8 |
| 0x2324-0x2328 | 调 0x2364 与 0x73b0，随后 0x2344/0x232c 断言/不可达 |

### 1.3 0x21dc 的 BootNext 代码是否正常可达？

- **静态代码上在路径里**：0x2034 的 BootNext 段位于 0x21c0，在线性控制流上。
- **动态上通常到不了**：0x2034 在到达它之前先执行 0x1e18→0x6880→0x14c84（LoadImage+StartImage）。0x14c84 在 0x14fb8 调 `gBS->StartImage`（gBS+0xd0）。如果 DefaultBDSBootApp（FV `046fae99...` 内 LinuxLoader）启动后不返回，0x2114 之后所有代码（包括 BootNext）都不执行。设备 logfs 显示 `BDS Entry` 后立刻 `Run LinuxLoader@...`，与这条路径一致。**没有另一个“跳过 BootNext”的显式 flag 分支**；绕过它的是更早的默认应用启动。
- 若 0x6880 返回 EFI_NOT_FOUND（两个默认应用变量都没有）或失败（0x1e18 只把 `EFI_NOT_FOUND` 当可继续，其他错误会让主函数先 DebugPrint/断言后仍继续到 0x2148），并且 AttemptUSBFirst 为 0 / `[sp+0x14]` 不为 1，才会走到 BootNext 读取。
- **注意**：即使走到 0x21dc，BootNext 也必须能从 gRT->GetVariable 读到；详见 §4。

### 1.4 旧文档地址复核

- 旧 docs/32 “主函数 0x2034”正确（函数实际从 0x2030 开始，0x2034 是 prologue 的第一条指令）。
- 旧文档 “0x1f0c 调 0x6880（读 DefaultChargerApp→DefaultBDSBootApp→0x14c84 加载）”正确；更准确说 0x1f0c 只是 `bl 0x6880`，真正的变量读取在其内部 0x68c0（DefaultChargerApp）、0x68ec（DefaultBDSBootApp）、0x6910（LoadAutoImageInPILFlag）。
- 旧文档 0x14c84 “加载 EFI”在方向上正确，但**它加载的是指定 FV GUID 内的文件，不是任意 FAT/分区路径**（见 §2.2）。
- 旧文档 0x27c4 “BootOrder 读取”正确（内部 0x27e0-0x27f4 调 0x3bfc，GUID=global）。

---

## 2. DefaultBDSBootApp、DefaultChargerApp、LoadAutoImageInPILFlag

### 2.1 类型、读取与 GUID（事实）

### 2.1.1 自定义变量服务协议（BDS 侧）

- 0x861c：`adrp x0,0x1d000; add x0,x0,#0x188; bl 0x13c6c; cbz x0; ldr x0,[x0,#0x18]`。
  - GUID 0x1d188 = **bedaeabc-5e70-4d66-9733-213d072b9d04**。
  - 0x13c6c 是 BDS 内部的协议定位封装（按 GUID 返回协议接口）；返回对象的 `+0x18` 是方法表，缓存到 0x1d880（0x3e34/0x3ea0）。
- 方法表偏移（BDS 调用点）：
  - `+0x08` → 0x3e78 (name, arg2)
  - `+0x10` → 0x3edc (name, buffer, size*) — DefaultChargerApp / DefaultBDSBootApp
  - `+0x18` → 0x3f48 (name, &u32) — LoadAutoImageInPILFlag / EnablePXE
  - `+0x20` → 0x3fac (name, &u32)
- 这三个变量名都是 **UTF-16 字符串**（0x17ae8 DefaultBDSBootApp、0x17b21 DefaultChargerApp、0x17b7a LoadAutoImageInPILFlag），用该自定义协议读取，**不是** gRT->GetVariable。
- 四个设备 dump（stage-20261215 / -2 / -3 / -4）的 `uefivarstore.bin` 中，`DefaultBDSBootApp`、`DefaultChargerApp`、`LoadAutoImageInPILFlag` 的 UTF-16 名称均为 **0 次命中**；而每次启动 BDS 都能读到并加载 LinuxLoader。→ 这些变量的存储不在 `uefivarstore` 的可见文本变量中（可能在 TZ 变量库，或由自定义协议返回默认值；具体是哪种未知）。

### 2.1.2 0x6880 的读取顺序（事实）

1. 0x68bc `bl 0x9cb4`（平台检查）
2. 0x68c0：`0x3edc("DefaultChargerApp", buf=sp+0x80, &size)`；0x68d8 将内容复制到 sp+0x40。
   - 若返回 0（成功）：跳到 0x6954，`0x14c84(&FV_631008b0, sp+0x40, 0)` 加载并启动。FV GUID 0x1d0d8=`631008b0-b2d1-410a-8b49-2c5c4d8ecc7e`。
3. 若 DefaultChargerApp 不存在：0x68ec `0x3edc("DefaultBDSBootApp", buf=sp+0x80, &size)`，size 上限 0x40。
   - 若返回非 0：0x690c `cbnz x0,#0x6a34`，直接返回该错误（即两者都不存在时返回错误，不会加载）。
4. 若 DefaultBDSBootApp 存在：0x6910 `0x3f48("LoadAutoImageInPILFlag", &sp+0xc)`。
   - `LoadAutoImageInPILFlag` 读取成功且值非 0、status=0 → 跳到 0x69d4。
   - 值为 0 或读取失败 → 0x6930 调 0x671c；若 0x671c 返回 0 → 0x69d0 → 0x69d4；若失败 → 0x6938 断言/报错。
   - 结论：`LoadAutoImageInPILFlag` 只控制是否经过 0x671c 检查，**不是**替代 DefaultBDSBootApp 的启动目标。
5. 0x69d4：调 0x5e70、0x5f20、0x6b20、0x15228 等；0x6a04 用 0xadcc 比较 DefaultBDSBootApp 路径前 7 个字符与 `"Kernel"`（sp+4 的 0x654b/0x6c65/0x6e72… 即 "Kernel"）。
   - 不是 Kernel 前缀 → 0x6a18：`bl 0x9cb4`；0x6a1c `0x14c84(&FV_046fae99, sp+0x80, 0)`；随后 0x6e6c。
   - 是 Kernel 前缀 → 0x6a64 走 PIL（Preloaded Image Loader）特殊路径（0x7030、0x3e78 等，本轮未深挖）。

### 2.1.3 读取失败行为（事实 / 推断）

- 0x6880 返回错误（0x6a34 返回 x19）→ 0x1e18 在 0x1f0c 后判断：`cbz x0, 0x1f28`；若 x0==`EFI_NOT_FOUND`（0x800000000000000e）也继续；否则 return 错误（0x1f4c）。主函数 0x2114 后对非零返回值 DebugPrint（0x2120-0x2144），随后仍继续到 0x2148。所以 **默认应用读不到并不会直接让 BDS 停在原地，而是继续走 AttemptUSBFirst → BootNext → BootOrder → 枚举兜底**（前提是 0x1e18 没有进入别的不可返回路径）。
- 若 DefaultBDSBootApp 存在且 0x14c84 成功 LoadImage/StartImage，则 0x1e18 后续 0x1f28 的 [iface+0x18] 等初始化仍会执行（如果镜像返回）；LinuxLoader 正常会接管。

### 2.2 0x14c84 加载器到底从哪里读文件（事实）

0x14c84(FvNameGuid*, PathString, arg3)：

- 0x14cf8-0x14d14：先调 0x3940 做前置定位。0x14d1c 再调 gBS+0x138（LocateHandleBuffer），`w0=2`（ByProtocol），GUID=0x1d2a8 = **220e73b6-6bdb-4413-8405-b974b108619a**（EFI_FIRMWARE_VOLUME2_PROTOCOL_GUID），而非 ESP/分区 GUID。
- 0x14d5c-0x14d78：对每个 handle 调 gBS+0x98（HandleProtocol）取 GUID 0x1d2e8 = **09576e91-6d3f-11d2-8e39-00a0c969723b**（EFI_DEVICE_PATH_PROTOCOL_GUID）的接口。
- 0x14d98-0x14de4：遍历 DevicePath 节点：
  - 0x8af4：节点首字节 ==0x7f（End）则跳过；
  - 0x8a44 / 0x8a78：`type w8,#0xff == 4` 且 `subtype == 7`（Media Device Path / Firmware Volume Media Device Path）；
  - 0x14dd0-0x14de0：`CompareGuid(devpath+4, x22)`（0x9ba0 是比较 16 字节 GUID），即比较 FV 节点中的 NameGuid 与传入的 FV GUID。
- 匹配后：0x14e2c `0x8fd4(handle, path)` 构造路径；0x14e64-0x14e88 调 `gBS->LoadImage(TRUE, gImageHandle, DevicePath, NULL, 0, &ImageHandle)`（gBS+0xc8）；0x14fa8-0x14fbc 调 `gBS->StartImage`（gBS+0xd0）。
- 0x14f2c/0x14f44/0x14f64 是失败日志；0x14c84 返回 0 表示镜像已 StartImage 成功（或至少启动成功）。

### 2.3 改 `uefivarstore` 里的 DefaultBDSBootApp 指向 qmcs 上 EFI 路径能否被加载？

- **基本不能**（高置信）：
  1. DefaultBDSBootApp 不是通过 gRT 读取，而是通过 0x1d880 指向的自定义变量协议读取；写 `uefivarstore` 的 8be4df61 或 882f8c2b 组文本变量，没有代码路径证明会被该协议看到（且现有 dump 中该变量根本不在 uefivarstore 中）。
  2. 即使自定义协议能读，`0x14c84` 的第二参数是**某个 FV 内部的路径字符串**，定位依据是 FV 设备路径节点的 NameGuid（0x1d118=`046fae99-cf2e-49ed-a6a8-a1488b7e80d3`），不是 FAT 卷上的路径；`qmcs` 是独立的分区块设备/FAT 卷，没有该 FV 的 Media FV 节点，`0x14c84` 不会在 qmcs 上找文件。
  3. 格式上 DefaultBDSBootApp 必须是 UTF-16 路径字符串（buffer 0x40 字节）；以 "Kernel" 开头会走 0x6a64 的 PIL 分支，否则走 0x14c84 的 FV 文件加载。它不接受设备路径包或 EFI_LOAD_OPTION。
- 三条路都断：**不是缺格式，而是读取协议和卷定位方式都不匹配 qmcs**。

### 2.4 三者关系总结

- `DefaultChargerApp`：优先级最高；存在则直接从 FV `631008b0...` 启动充电应用，**不会再看 DefaultBDSBootApp**。
- `DefaultBDSBootApp`：仅当 DefaultChargerApp 不存在时读取；加载 FV `046fae99...` 内文件（LinuxLoader 所在 FV）。
- `LoadAutoImageInPILFlag`：仅在 DefaultBDSBootApp 存在时读取；决定是否先做 0x671c 检查，不改变加载目标。

---

## 3. Boot#### / BootOrder / BootNext 与设备路径（已确认部分）

### 3.1 变量层（事实）

- `BootNext`：变量名 UTF-16 0x16b4a，GUID=`8be4df61-93ca-11d2-aa0d-00e098032b8c`（0x1d0c8），长度必须=2 字节；BDS 读取成功后删除它、写 BootCurrent，并格式化 `Boot%04X` 去查找对应的 `Boot####` 变量（0x2268→0x2688→0xd99c）。
- `BootOrder`：0x27c4 用 0x3bfc（x1=NULL 由 0x3bfc 强制换为 global GUID）读取；要求 size>=2（0x280c），按 `size>>1` 个 uint16 遍历（0x285c），每个元素调 0xd9e8 查 Boot####、0xa090 加入选项链表。
- `Boot####`：名称由 0x2224 `UnicodeSPrint(sp+0x18, 0x12, "Boot%04X" 0x16b5c, bootnext_value)` 生成。0x2688：0xd99c(名称,&选项结构)；0x13828；0x2728(选项) → `SetVariable("BootCurrent", global, 6, 2, [选项])`，`0xd408(gImageHandle, [选项+0x28], [选项+0x30], [选项+0x38])` 启动，最后删除 BootCurrent。
- `BootCurrent`：2 字节，值为 boot 号，SetVariable 中属性 6（NV|BS）。

### 3.2 EFI_LOAD_OPTION / 设备路径解析（未知，未完成）

- 本轮只锁定到 0xd99c（按 `Boot%04X` 取回 Boot#### 原始变量并构建选项结构）、0x2728（写 BootCurrent 并调 0xd408）、0x14c84（FV 设备路径 Media FV 节点匹配）。
- **尚未逐行核对** 0xd99c/0xd408 对 `EFI_LOAD_OPTION`（Attributes/FilePathListLength/OptionalData）、FilePathList 中的 HardDrive 节点（分区号/PartitionStart/PartitionSize/PartitionSignature GUID）、随后如何用 BlockIo/SimpleFileSystem 打开对应分区路径，以及是否接受非 ESP 分区类型（qmcs 的 358740b1-34bd-4e4c-9656-3454f0a8fdd9）。这些标为未知，不应据本报告下结论。
- 已知参照点：0x14c84 的 FV 匹配只看 Media FV 节点（type=4/subtype=7）的 NameGuid；Boot#### 的文件路径解析走另一套（0xd99c/0xd408），代码不同，不能混用结论。

---

## 4. BDS 如何枚举文件系统卷（0x1a50 / 0x18c8）

### 4.1 事实

- 0x1d68(w0,w1,w2)：初始化链表 0x9fc8；调用 `0x1a50(list, w1=w0, w2=w1)`；成功则 `0x18c8(list)`，并打日志（字符串 0x1668c/0x1666e 等）；最后置位 0x1d86d。
- 0x1a50(list, category, flag)：
  - 0x1a80：根据 `[0x1d86c]` 决定是否 0xd7d4；
  - 0x1a94-0x1ab8：首次打印 category 对应字符串（category 0..3 → 0x16b88 指针表的 0x16521/0x16549/0x16579/0x165ab）：
    - 0 `[QcomBds] Enumerating all boot options`（0x16521）
    - 1 `[QcomBds] Enumerating removable boot options..`（0x16549）
    - 2 `[QcomBds] Enumerating non-removable boot options`（0x16579）
    - 3 `[QcomBds] Enumerating USB media boot options`（0x165ab）
  - 0x1ac0-0x1ae4：`gBS->LocateHandleBuffer(ByProtocol, GUID@0x1d298, NULL, &count, &handles)`，GUID 0x1d298 = **964e5b22-6459-11d2-8e39-00a0c969723b** = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID。
  - 0x1b0c-0x1b28：对每个 SimpleFileSystem handle 调 gBS->HandleProtocol（GUID@0x1d228=`d2b2b828-0826-48a7-b3df-983c006024f0`，具体协议名未查）取得设备信息。
  - 0x1b30-0x1bb0：0x9088 取设备路径；按 category 检查可移动介质字节 `[iface+8]->+4`、0x1620（USB/可移动判断）、0x493c（可启动性）；0x1bb0-0x1bf4 生成选项描述（Removable Media/Non-removable Media/USB Media 0x16aca/0x16aea/0x16ab6）并 `0x91ac` 分配节点加入链表。
  - 0x1b? 后续调用 0xc3b0 打印 `[QcomBds] Adding new boot/driver option Boot%04X, Description: %s`（0x1662b）等。
- **BDS 自身不检查 GPT 分区类型 GUID**：0x1a50 的入口是 SimpleFileSystem handle 列表；它没有读取 PartitionType GUID 的代码。分区是否被 `PartitionDxe` 识别、FAT 驱动是否挂载、SimpleFileSystem handle 是否出现，取决于 PartitionDxe/Fat 驱动。qmcs（类型 358740b1-34bd-4e4c-9656-3454f0a8fdd9）是否能得到 SimpleFileSystem handle，本轮**未分析 PartitionDxe**，标为未知。
- “Enumerating all boot options”（category 0）的调用点：
  - 0x2448-0x2454（在 0x2364 内）：`w0=0, w1=1, w2=0` 调 0x1d68 → 0x1a50(category=0, flag=1)。0x2364 仅在 `[sp+0x14]==1` 或 AttemptUSBFirst 非 0 时被 0x21bc 调用。
  - 正常主路径 0x2314 的 `w0=1` 只触发 category=1（removable），不是 category=0。
- 日志里没出现 `Enumerating all boot options`：在正常启动中可以是完全正常的——若 DefaultBDSBootApp 成功启动 LinuxLoader，枚举代码根本没执行；即使执行兜底，也是 category=1 的字符串。旧 docs/32 §3.5 的“日志缺失弱证据”判断正确；P0-3 结论“qmcs EFI 未被枚举”确实只能说明“没有执行到枚举”，不能说明“枚举到了但 qmcs 被过滤”。
- **vivo 配置屏蔽枚举**：QcomBds 的 0x1a50/0x18c8 中没有发现 vivo 自定义的开关判断；只有 category 与 AttemptUSBFirst/热键/EnablePXE 相关。是否存在别的驱动/vivo 配置影响 SimpleFileSystem handle 列表，本轮未发现证据（未知）。

### 4.2 0x18c8 选项循环（事实）

- 0x18c8 遍历链表选项：0x493c 检查可启动；打印 `Booting option %d:(Boot%04X) "%s"`（0x164b1）；0x13828、0x5e70、0x5eec；0x1620 判断；0x1700 尝试（失败打印 0x164d4 等）；0x2728 最终启动。返回状态。
- 这解释了 P0-4 没有 BootTestRan 的另一种可能：只要默认应用先启动，这个循环同样不会执行。

---

## 5. 其他可影响 BDS 加载的变量/路径

| 变量/路径 | GUID/协议 | 读取点 | 作用 | 写入 uefivarstore 是否能被 BDS 看到 |
|---|---|---|---|---|
| `DefaultChargerApp` | 自定义协议 [0x1d880]+0x10 | 0x68c0 | 从 FV `631008b0...` 启动 | 否（自定义协议，uefivarstore 中无该名） |
| `DefaultBDSBootApp` | 自定义协议 [0x1d880]+0x10 | 0x68ec | 从 FV `046fae99...` 启动 LinuxLoader | 否（同上） |
| `LoadAutoImageInPILFlag` | 自定义协议 [0x1d880]+0x18 | 0x6910 | 控制 0x671c 检查分支；不改变加载目标 | 未知/大概率否 |
| `EnablePXE` | 自定义协议 [0x1d880]+0x18 | 0x23a8 | 非 0 时调 0x848c（PXE 初始化/启动） | 未知/否 |
| `AttemptUSBFirst` | gRT；GUID `77fa9abd-0359-4d32-bd60-28f4e78f784b` | 0x2160 | 非 0 或启动模式=1 → 0x2364：循环枚举可启动选项（category=0）+ USB 延迟 | 否（gRT 走 VariableDxe→SCM/TZ，见 §4） |
| `BootUsbFirstDelayValue` | gRT；GUID `882f8c2b-9646-435f-8de5-f208ff80c1bd` | 0x23cc | 0x2364 的延迟毫秒数（秒*1000，默认 30000ms） | 否（gRT） |
| `BootNext` | gRT；global GUID `8be4df61...` | 0x21c0 | 单次启动指定 Boot#### | 否（gRT） |
| `BootOrder` | gRT；global GUID | 0x27c4 | 按顺序尝试 Boot#### | 否（gRT） |
| `Boot####` | gRT；global GUID | 0x2688/0xd99c | 启动选项 | 否（gRT） |
| `BootCurrent` | gRT；global GUID | 0x2250/0x2728 写入 | 当前启动项记录 | 否（gRT） |
| 热键/启动模式 | 0xd884（0x1e18 中调用，写 `[sp+0x14]`） | 0x21ac | `[sp+0x14]==1` 触发 0x2364 | 取决于硬件按键/热键，不是变量 |
| `DefaultChargerApp` 对应 FV / `DefaultBDSBootApp` 对应 FV | FV NameGuid | 0x6954 / 0x6a1c | 固定 FV 内加载 | 不适用（FV GUID 硬编码在 0x1d0d8/0x1d118） |

### 5.1 最关键的“可改路径”评估

- 想让 BDS 加载我们的 EFI，**继续改 uefivarstore 里的 BootNext/BootOrder/Boot0001 不会命中**，因为 BDS 的 gRT 读的是 VariableDxe 的 SCM/TZ 后端，而不是 uefivarstore 分区。
- `AttemptUSBFirst` 同样走 gRT，写入 uefivarstore 也大概率不被 BDS 看到；但它是一个可用的**检测探针**（如果写入后出现了 0x2364 的日志/延迟，说明 gRT 也读 uefivarstore，可推翻上面的结论；如果不出现，则支持 gRT 不读 uefivarstore）。注意该路径会尝试启动所有可启动选项，有副作用。
- 真正影响 BDS 加载目标的是自定义变量服务中的 `DefaultBDSBootApp`/`DefaultChargerApp`。若能改写它们（目前不在 uefivarstore 中，且不在 gRT 后端），并把值设为一个我们控制内容的 FV 内路径，才可能让 BDS 的 0x6880 加载我们的 EFI；但 0x14c84 只在指定 FV 内找文件，不是 qmcs FAT 卷。现实路径是：要么让 BDS 的兜底枚举路径真正执行（且 qmcs 能被 SimpleFileSystem 暴露为可启动卷），要么把我们的 EFI 放进 BDS 会扫描/挂载的卷并让启动选项命中。
- 若 `qmcs` 是类型 358740b1... 的分区，**PartitionDxe/FAT 是否把它暴露成 SimpleFileSystem handle 是决定性的未知项**；这需要单独分析 `out/uefi_unpack/pe_root_56180_gz0_8_2410f0_0.efi`（PartitionDxe）与 Fat 驱动，本轮未做。

---

## 6. 变量后端（VariableDxe vs uefivarstore）的静态证据

- 文件：`out/uefi_unpack/pe_root_56180_gz0_8_c3a18_8.efi`（VariableDxe，入口 0x1000，主初始化 0x1830→0x2630）。
- 0x2630 流程：0x8468 → 0x2450 → 0x2a20 → 0x5790 → 安装 Variable Policy 等协议。
- 0x2450：
  - 0x5bd0 通过自定义变量协议（GUID 0xd0e8=bedaeabc...，与 BDS 的 0x1d188 同一个）读取 `VarStoreQseeStorId`（字符串 0xa2f8），结果存到 0xd388。
  - 0x2290(store id) 选择 0xd048/0xd058/0xd068/0xd078 之一；0x2160 定位 varstore 分区并打印 `Varstore partition %g - #handles = %d`（0xa1cb）。
- 0x2a20（SCM 变量服务初始化/UefiSecApp 变量）：
  - 0x2fb0/0x3058：`gBS->LocateProtocol(GUID@0xd1b8=77ed108d-8524-4b8b-9d2e-34987aecb9c1)` 得到 `[0xd3b8]`。
  - 0x30f0-0x3120：调 `[0xd3b8]+0x28`，`w1=3`，`x3="qcom.tz.uefisecapp"`（0xa4d2）。失败打印 0xa4f1。
  - 0x2ae4/0x2b90：读 `VarTableInit`（UTF-16 0xa454）、`UefiSecAppLoadAddr`（0xa46e）、`UefiSecAppVersion`（0xa494），GUID 均 0xd0d8=`882f8c2b-9646-435f-8de5-f208ff80c1bd`；0x2bf0 写 `UefiSecAppId`（0xa4b8，属性 6，4 字节）。
  - 0x2630 尾部 0x20a8：打印 sync 结果（0xa142/0xa173/0xa198：Failed/Successfully/Disabled syncing all UEFI tables）。
- 0x3250（GetVariable）：
  - 0x32e0 检查 0xd4d0 初始化标志；0x3300-0x336c 构造请求头（字段 0x8000、0x1c、name 长度、GUID 长度 0x10、size 等）；
  - 0x3464-0x3494：`x0=[0xd3b8]`，`x8=[x0+0x28]`，`w1=6`，`x2=0xd4e8`（请求 GUID），`x3=请求缓冲区`，`x4=..., x5=..., w6=...`，`blr x8`；
  - 失败则打印 0xa51b（ScmSlowsyscall failed）。
- 0x36xx、0x39xx、0x3dxx-0x54xx 是同类封装（SetVariable/GetNextVariableName/QueryVariableInfo 等），都走 `[0xd3b8]+0x28`。
- 因此：**gRT->GetVariable/SetVariable 的实现是“SCM 协议 + TZ 应用 qcom.tz.uefisecapp 的变量服务”**。结合 Linux 内核公开邮件列表的 TEE EFI-var 驱动说明，Qualcomm 平台 EFI 变量存放在 QTEE（uefisecapp TA 内存 + RPMB 持久化）中（外部旁证：`[PATCH v4 0/7] Add TEE based client driver for UEFI Secure Application`，lists.openwall.net，2026-10-06）。这解释了 gRT 侧 BootNext 看不到 uefivarstore 的原因（**推断，高置信；本机未安装/调试 TZ，未从 TZ 侧直接取证**）。
- 同时 VariableDxe 仍保留 varstore 分区/同步逻辑（0x2160、0x20a8），说明 uefivarstore 在 Qualcomm 变量体系中另有用途（ABL 读取/固件变量同步）；其精确分工本轮未完全追踪（未知）。

### 6.1 为什么 GpuConfiguration 生效而 BootNext 不生效

- **事实**：你在 `uefivarstore` 里改 `GpuConfiguration`（882f8c2b 组）后，cmdline 变成 `msm_kgsl.preempt_enable=0`（ABL 侧消费，实测）。
- **事实（代码）**：BDS 的 BootNext/BootOrder 读取使用 gRT->GetVariable（0x3bfc→[0x1d988]+0x48），而 VariableDxe 把 gRT->GetVariable 接到 `77ed108d...` SCM 协议 → `qcom.tz.uefisecapp`（0x3464、0x3120）；VariableDxe 不把 `uefivarstore` 分区作为 gRT 全局变量的直接读取源。
- **推断**：`GpuConfiguration` 由 ABL/Qualcomm 侧通过直接读取 `uefivarstore` 的路径消费（具体 ABL 代码本轮未反汇编）；BDS 的 BootNext/BootOrder 走 TZ 变量库，所以写 `uefivarstore` 不生效。两者的存储/读取路径不同，不矛盾。
- **未知**：`uefivarstore` 与 TZ 变量库之间是否存在同步/镜像（例如 0x20a8 的 “sync all UEFI tables” 是否把某些变量回写/同步到 uefivarstore）；`DefaultBDSBootApp` 等变量实际存于 TZ 库还是其他存储；自定义协议 0xbedaeabc 的 provider 是哪个模块。

### 6.2 其他 UEFI 可变项

- `SecurityFlag`、`PIL_Lock` 等字符串在模块中存在（ScmDxe / QcomBds），但不在本次追踪的 BDS 主路径上，未确认其对 BDS 加载的影响（未知）。
- QcomBds 还调用 `0x6ecc`、`0x7e0c`、`0x8590` 等平台初始化/热键函数，其中 0x8590 在 0x1ef4 调用（0x1e18 内），结果非 0 时返回错误；这些不属于变量后端问题，未展开。

---

## 7. 真机实验建议（最小改动、可回退、明确判据；本轮未执行）

> 所有 uefivarstore 修改都应在 Android root/stage 内完成，并先备份 524288 B 分区、记录 sha256；锁态下 fastboot 不能刷写 uefivarstore，若 Android 无法启动则恢复通道有限。因此建议先做“只读/低风险”验证，再决定是否写入。

### 实验 A（优先，验证 gRT 是否读 uefivarstore）

- **最小改动**：在 `uefivarstore` 的 Qualcomm/平台变量存储中新增 `AttemptUSBFirst`（名称 UTF-16，GUID `77fa9abd-0359-4d32-bd60-28f4e78f784b`，1 字节值=1）；或把已存在的同名变量改为 1（当前 dump 中缺失）。
- **预期判据**：
  - 若 BDS 走了 0x2148 的 gRT 读取（且到达该点），logfs 应出现 `[QcomBds] Removable boot path`（0x16a14）、可能 `Enumerating all boot options`（0x16521）、`BootUsbFirstDelayValue` 相关延时行为；设备会尝试启动可移动/全部启动项（最多约 30 秒，可用 `BootUsbFirstDelayValue` 调整）。
  - 若完全没有上述日志、且行为不变，则支持“gRT 不读 uefivarstore”（或根本没走到 0x2148，见注意事项）。
- **注意**：0x2148 在 0x1e18 之后；如果 DefaultBDSBootApp 仍成功启动 LinuxLoader 不返回，此实验也不会产生效果。要区分“gRT 不读”和“代码未到达”，需要先使 DefaultBDSBootApp 路径不接管启动（见实验 B）。
- **可回退**：恢复备份的 524288 B uefivarstore 镜像（需 Android root/stage）。副作用：AttemptUSBFirst=1 可能导致 BDS 进入 USB/全局启动延迟循环，若目标卷有可启动 EFI 可能被意外启动；务必提前确认 qmcs/其他卷内容并准备恢复。

### 实验 B（验证 DefaultBDSBootApp 的读取协议/存储）

- **最小改动**（风险中高）：在 uefivarstore 中新增/修改 `DefaultBDSBootApp` 为 UTF-16 字符串（如 `\EFI\...` 或一个故意不存在的 FV 内路径），观察 BDS 是否读到并改变行为（启动失败/日志/进入 BootNext 路径）。
- **预期判据**：
  - 若 BDS 读取成功，会尝试从 FV `046fae99...` 加载该路径；若路径不存在，0x14c84 返回错误，0x6880 返回非 EFI_NOT_FOUND 错误，0x1e18/主函数继续走 0x2148→BootNext/BootOrder（此时若 BootNext 可被 gRT 读到，会被删除并写 BootCurrent）。
  - 若完全无变化（仍正常加载 LinuxLoader），说明 uefivarstore 中的 DefaultBDSBootApp 不被 0x1d880 自定义协议读取。
- **风险**：如果 DefaultBDSBootApp 真被该存储读取且改坏，可能无法启动 Android；锁态下没有 fastboot 回退。建议仅在已确认 Android root 可恢复、且备份完整时做；更安全的是先通过只读手段确认该变量实际所在分区，再做。

### 实验 C（验证 qmcs 是否被暴露为 SimpleFileSystem，避免无效改 BootNext）

- **最小改动**：将 qmcs 分区的 GPT 类型 GUID 改为 ESP（`c12a7328-f81f-11d2-ba4b-00a0c93ec93b`）或在一个普通 FAT 分区上做对照（先备份 GPT 头与 qmcs 内容）；**不写 uefivarstore BootNext**，先只用现有兜底枚举路径观察。
- **预期判据**：在能到达枚举的启动中，logfs 出现 `Enumerating removable boot options..`（category=1 字符串 0x16549）及 `Adding new boot/driver option Boot%04X...`（0x1662b），且新增的 Boot 号数量/描述中包含 qmcs 卷；配合 `BootTestRan` 或 EFI 载荷写标志验证是否真正启动。若改类型后出现、不改时不出现，则证明 PartitionDxe/FAT 对非 ESP 类型的过滤是 qmcs 不可见的根因；若都不出现，则问题在“枚举路径未执行/被默认应用抢占”，而非分区类型。
- **风险**：改 GPT 分区类型可能导致分区驱动重新挂载/Android 数据分区识别异常；仅对 qmcs（当前无 Android 用途的测试分区）实验，并先备份 GPT 头与分区内容。

### 最小可行的下一步（按优先级）

1. 先做 **只读**：分析 `PartitionDxe`（2410f0）与 Fat 驱动是否仅接受标准 GPT 类型/是否绑定 qmcs 类型 358740b1...；同时全量扫描 uefivarstore/其他分区，确认 `DefaultBDSBootApp` 等自定义协议变量存放位置（若能找到，就可改它而无需碰 gRT）。
2. 确认后，优先实验 **让 0x6880 的 DefaultBDSBootApp 读取失败或改指向受控 FV 路径**，或在能到达枚举的路径上实验 **qmcs 的 ESP 类型化**。这两条都比继续写 `BootNext` 更有希望命中 BDS 真实读取的路径。
3. 任何写 uefivarstore 的实验都带明确判据（BootNext 是否被删除、BootCurrent 是否出现、日志字符串是否出现、变量副作用），并留完整备份与恢复脚本。

---

## 8. 事实 / 推断 / 未知 一览

### 8.1 事实（静态反汇编直接证据）

- QcomBds PE Entry=0x1000；0x2034 是 BdsArchProtocol 回调函数（0x2564 安装，数据 0x1d428→0x2030）。
- 主函数 0x2034 的调用顺序：0x1e18（含 0x1f0c→0x6880）→ AttemptUSBFirst（gRT，0x2148）→ 0x2364 分支（条件）→ BootNext（gRT，0x21c0，0x3bfc 强制 global GUID 8be4df61...）→ BootOrder（gRT，0x27c4）→ 0x18c8；
- 0x6880 用自定义变量协议（[0x1d880]，GUID bedaeabc-5e70-4d66-9733-213d072b9d04）读 DefaultChargerApp/DefaultBDSBootApp/LoadAutoImageInPILFlag；读 DefaultChargerApp 成功即启动 FV `631008b0...` 内文件；否则读 DefaultBDSBootApp 并启动 FV `046fae99...` 内文件；LoadAutoImageInPILFlag 只影响 0x671c 分支。
- 0x14c84 通过 FV2 协议（GUID 220e73b6...）和 DevicePath 的 Media FV 节点（type 4/subtype 7）比较 NameGuid，然后 LoadImage/StartImage；不是从 FAT 分区路径加载。
- FV `046fae99-cf2e-49ed-a6a8-a1488b7e80d3` 存在且包含 LinuxLoader（在 out/abl-os4 与 gz_root 中可查）。
- BDS 0x1a50 使用 SimpleFileSystemProtocol（964e5b22...）的 handle 列表枚举；没有 GPT 分区类型检查代码；“Enumerating all boot options” 只在 0x2364（category=0）里，0x2314 兜底是 category=1（removable）。
- VariableDxe（c3a18）把 gRT GetVariable/SetVariable 换成自己的实现（0x18f0/0x1b20），内部经 77ed108d-8524-4b8b-9d2e-34987aecb9c1 协议调用 qcom.tz.uefisecapp（0x3464、0x30f0-0x3120；字符串 0xa4d2/0xa4f1/0xa4e5/0xa51b）。
- 四个 uefivarstore dump 中都不含 DefaultBDSBootApp/DefaultChargerApp/LoadAutoImageInPILFlag/AttemptUSBFirst/BootUsbFirstDelayValue 的 UTF-16 名称；含 BootNext/Boot0001/BootOrder（以及 stage-4 的 GpuConfiguration）。

### 8.2 推断（高置信/中置信）

- （高）正常启动的 `Run LinuxLoader` 来自 0x1e18→0x6880→0x14c84 的 DefaultBDSBootApp 路径；因此 BootNext/BootOrder/枚举等后续代码在正常启动中通常不可达。P0-4 的“BootNext 未被消费”既因启动前被 LinuxLoader 抢占，也因 gRT 不读 uefivarstore。
- （高）写 `uefivarstore` 的 BootNext/BootOrder 对 BDS 无效，因为 BDS 通过 gRT→VariableDxe→SCM/TZ（uefisecapp）读取，uefivarstore 不是 gRT 的后端；GpuConfiguration 生效是因为它走 ABL/Qualcomm 直接读取 uefivarstore 的路径。
- （中）DefaultBDSBootApp 的实际存储不在 uefivarstore 可见变量中（dump 无该名称但启动可读到）；可能位于 TZ 变量库或其他非 uefivarstore 存储，也可能由自定义协议给默认值。
- （中）P0-3 的 qmcs 未被执行，不足以判定 PartitionDxe 不枚举非 ESP；应先确认枚举路径是否执行过。

### 8.3 未知（未完成/未验证）

- `EFI_LOAD_OPTION` 的完整解析（0xd99c/0xd408；FilePathListLength、HardDrive 节点、PartitionNumber/Start/Size/GUID、optional data、非 ESP 分区接受性）。
- `PartitionDxe`（2410f0）/Fat 驱动是否识别并挂载 qmcs 的 GPT 类型 358740b1-34bd-4e4c-9656-3454f0a8fdd9，以及是否有 vivo 配置屏蔽。
- 自定义变量协议 `bedaeabc-5e70-4d66-9733-213d072b9d04` 的提供模块（provider）、方法表各方法的确切语义与底层存储（TZ 变量库/uefivarstore/默认值）。
- `uefivarstore` 在 Qualcomm 变量体系中的准确角色；`VarStoreQseeStorId` 的值在运行时的实际来源与 0x2290 选择结果；0x20a8 “sync all UEFI tables” 是否把变量写入/同步到 uefivarstore。
- ABL 读取 `GpuConfiguration` 的具体代码路径（本轮未反汇编 ABL）。
- `DefaultBDSBootApp` 为 “Kernel” 前缀时 PIL 路径（0x6a64）的完整行为。
- BDS 0x861c 所用自定义变量协议的具体名称（GUID 来自代码常量，未找到提供者模块）。

---

## 9. 复现方式（只读）

- QcomBds：用 Python `pefile` 取 `AddressOfEntryPoint=0x1000`；用 `capstone`（ARM64，开 skipdata）反汇编指定区间；字符串表用 ASCII/UTF-16 扫描并按 RVA 索引。
- 关键反汇编区间：
  - QcomBds：0x1000-0x1400（入口）、0x18c8-0x1e18（循环/枚举/默认路径）、0x2030-0x2360（主函数）、0x2364-0x24ec（USB 启动）、0x2688-0x28c0（Boot####/BootOrder）、0x3bfc-0x4090（变量包装）、0x6880-0x6f00（默认应用）、0x861c-0x86d0（自定义协议定位）、0x14c84-0x15010（FV 镜像加载）。
  - VariableDxe：0x1000-0x1e00（初始化）、0x1e00-0x2630（varstore 分区/sync）、0x2a20-0x3238（SCM 变量服务/qsee）、0x3250-0x35cc（GetVariable）、0x9c58-0x9cb0（协议定位）。
- 关键 GUID/字符串偏移已在正文标注（QcomBds 0x1d0c8/0x1d188/0x1d298/0x1d2a8/0x1d0d8/0x1d118 等；VariableDxe 0xd0d8/0xd1b8/0xa2f8/0xa4d2 等）。
