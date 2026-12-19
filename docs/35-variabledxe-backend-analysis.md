# 35 · VariableDxe / VerifiedBootDxe / uefisecapp 变量后端静态分析

> 2026-12-15 · 仅离线静态分析（+ 对已有 device_dump/logfs 的离线核对）；未连接设备、未改其他文件。
> 对象：
> - `out/uefi_unpack/pe_root_56180_gz0_8_c3a18_8.efi`（VariableDxe，ImageBase 0，`.text` 0x1000–0xd000）
> - `out/uefi_unpack/pe_root_56180_gz0_8_78830_0.efi`（VerifiedBootDxe，ImageBase 0，`.text` 0x1000–0xd000）
> - `out/images/os4/uefisecapp.img`（200,704 B，ELF64 AArch64 ET_DYN）
> 工具：Python 3.14 + pefile + capstone（自写 RVA 反汇编/字符串交叉引用/ELF 动态符号解析）。

## 0. 结论摘要（先给答案）

1. **VariableDxe 的 UEFI 变量服务并不直接访问 uefivarstore 分区。** UEFI 运行时服务表（gRT）的 `GetVariable`(+0x48)=RVA `0x18f0`、`GetNextVariableName`(+0x50)=`0x1a30`、`SetVariable`(+0x58)=`0x1b20`、`QueryVariableInfo`(+0x80)=`0x1c70`（在 `0x27fc–0x2848` 写入）。它们全部经锁封装后进入 `ScmCmdVar.c` 的串行命令函数（`0x3250`/`0x3970`/`0x35f0`/`0x3d40`/`0x3fb0`/`0x4220`/`0x43f0`/`0x45d0`/`0x4880`/`0x4b30`/`0x4ea0`/`0x5140`/`0x5370`），把请求写进 0x20000 B 共享缓冲区，调用 QseeCom 协议（GUID `77ed108d-8524-4b8b-9d2e-34987aecb9c1`，d1b8）的 `+0x28` 方法，`cmd id=6`，目标是 TA **`qcom.tz.uefisecapp`**（AppId 通过 `0x2fb0` 用字符串 `qcom.tz.uefisecapp` 取得，失败打印 `Failed to retrieve App ID for uefisecapp`）。
2. **uefisecapp TA 自身的变量表存在 QSEE storage（RPMB 类）后端，不是 GPT `uefivarstore` 分区。** TA 动态符号表（ELF dynsym 370 项）含 `DataMgrOpen/Read/Write/Init`、`TzGetVariable/TzSetVariable/TzSyncVarTables`、`TzVariablePolicy*`；`DataMgrRead`(0x1368) 调 `qsee_stor_read_sectors`（PLT 0x80）@0x13d0，`DataMgrWrite`(0x1658) 调 `qsee_stor_write_sectors`（PLT 0xa0）@0x17cc/0x18f8/0x1a08，`DataMgrOpen`(0x2488) 调 `qsee_stor_device_init`@0x258c、`qsee_stor_open_partition`@0x2608、`qsee_stor_client_get_info`@0x2628；字符串有 `HMAC Failed`/`CalculateHmac`/`gen_key_for_rpmb`、`qsee_stor_read_sectors`、`DataStoreInfo` 等。**推断（高置信）：UEFI DXE 变量表由 TA 通过 QSEE storage 扇区读写（RPMB 承载），带 HMAC 校验。**
3. **`uefivarstore` 是 ABL/XBL 这一路的共享 DataStore 变量库**（PTBL 4 分区 × 2 bank，VAR2+DStr 格式；分区按 VAR2 table attrs 区分：p0=0x3、p2=0x7、p1=0x27、p3=0xf）。所以：`fastboot oem set-gpu-preemption` 写进去的 `GpuConfiguration`（GUID `882f8c2b…`）能被 ABL 读并拼 kernel cmdline；而我们把标准组 `8be4df61…` 的 `BootNext/BootOrder/Boot0001` 写进 uefivarstore 后，BDS 通过 VariableDxe→TA 读的是另一套（QSEE storage）变量库，看不到这些值，故不消费 BootNext、不写 BootCurrent。**这解释 docs/33 的现象，且 docs/33 里 p0_b1/p2_b1 的 MTC/RunCycles 变化更可能是 ABL/XBL 自己的 DataStore 更新，而不是 UEFI VariableDxe 的回写（未完全排除 UEFI 经 TA 写回，但 TA 代码路径指向 QSEE storage）。**
4. **SecurityFlag 不是 UEFI 变量，而是 UEFI Config Lib 的 ASCII 配置键。** VerifiedBootDxe `0x4a54` 通过配置协议（`0x4a10`→`0x83d0`）按 ASCII 名 `"SecurityFlag"`（0x8d48）读 4 字节值；`0x27b8` 另把该值右移 7 位输出（bit7）。`RWDeviceState`（0x15a4）选路：先 `0x3958` 经 SCM SIP 读安全状态（内部 `0x3830`；非安全掩码 `0x8703` 任一位置位→日志 `Non-secure device: Security State` 且输出 0）；若结果=安全 **且** `SecurityFlag & 0x80` 非零 → 走 RPMB/Keymaster（`0x202/0x203` 经 QseeCom 对 `keymaster` TA，0x2000 B 缓冲，AppId 缓存在 d278）；否则走 `devinfo` 分区（`read_partition` 0x28d4 / `write_partition` 0x2a74，按分区标签 `"devinfo"` 走块设备协议，日志 `Succeed using devinfo!`）。运行态 logfs 已有实证：每次先 `Non-secure device: Security State: (0xC0C54)`，随后 `Succeed using devinfo!`（15 次/启动）；0xC0C54 & 0x8703 ≠ 0，故**本机固定走 devinfo，与 SecurityFlag 取值无关**。SecurityFlag 读取失败则会打印 `Unable to read the security flag` 并使 RWDeviceState 返回错误（不会落到 devinfo）。
5. **Android uid0 写 uefivarstore 能影响 ABL 的 DataStore 变量**（Qualcomm 组如 `GpuConfiguration`/MTC/RunCycles，ABL 自己读写 uefivarstore），**不能影响 UEFI DXE 的标准变量服务**（BootNext/DefaultBDSBootApp 等在 TA 的 QSEE storage 变量表里）；因此 P0-4 路线对 BDS 无效，`DefaultBDSBootApp` 同理不能靠写 uefivarstore 生效。**Keymaster 0x202/0x203 是 VerifiedBootDxe 的 RPMB 路径写 KM device-state（devinfo 同构状态对象）用的，不是 UEFI 变量写入口**；Android 侧能否发这两个 TA 命令（及访问策略）未验证，且即便写入，本机 RWDeviceState 实际选 devinfo，不会消费 KM 状态。
6. **uefisecapp.img 是 QSEE TA 的 ELF64 AArch64 ET_DYN**（3 个 PT_LOAD + PT_DYNAMIC，入口 0），无 section header 但保留 `DT_SYMTAB/DT_STRTAB/DT_HASH`（370 符号，249 个函数，含上述符号）；无任何内嵌签名区/证书区（数据段内有 vivo attestation CA 字符串但不是镜像签名）。**未见“uefisecapp 镜像签名”可离线验证的证据，签名形式/是否由 TZ 验证属未知。** `GetVarstoreHackFlags`（0x5164）只是读全局 dword 0x20384；`SetVarstoreHackFlags`（0x5148）写它；`TzVariableInitialize` 0xc198–0xc2d0 依据 VarInit 参数（+0xb2）bit4/bit5 生成 0x100000/0x200000 并调用 SetVarstoreHackFlags，对应字符串 `ENABLE_WR_RD_COMPARE_CHECK set`/`ENABLE_CACHE_CLEAN set`——**是读写回校验/缓存清理调试开关，不负责存储后端选择，也与熔丝无关**。`qsee_is_sw_fuse_blown` 在 TA 里唯一直接调用点是未命名函数 0x280（0x2bc，fuse id=2；未烧则调 `qsee_blow_sw_fuse(2)`，已烧则置全局字节 0x1e150=1），与变量表/存储选路无直接调用关系。`VariablePolicy` 系列（TzVariablePolicy* 0x7f88/0x836c/0x8668/0x86f8/0x8fd0/0x9060 等）在 TA 内做属性/策略检查（TzVariablePolicyCheck/Register/Initialize 等），属变量服务自身策略引擎，不是后端选择器。

## 1. VariableDxe 变量服务与存储选路（证据）

### 1.1 运行时服务与命令 ABI
- gRT 写入（`0x27fc–0x2848`）：+0x48→`0x18f0`，+0x50→`0x1a30`，+0x58→`0x1b20`，+0x80→`0x1c70`；随后 `InstallMultipleProtocolInterfaces` 注册 VariableArch/VariableWriteArch/VariablePolicy 等协议（GUID `1e5668e2-8481-11d4-bcf1-0080c73c8881`、`6441f818-6362-4e44-b570-7dba31dd2453`、`f9085b9d-9304-40fb-8fe0-4aee3b1a784b`、`81d1675c-86f6-48df-bd95-9a6e4f0925c3` 等）。
- 命令 payload 头（`ScmCmdVar.c`）：`{cmd_id, total_size, ...}`，公共字段含 name 长度/name/guid/attrs/size。已识别命令：
  - `0x8000` GetVariable（`0x3250`，name+guid+attrs_out+size*+data；响应 `+8` 状态、`+0xc` attrs、`+0x10` DataOffset、`+0x14` DataSize）；
  - `0x8001` SetVariable（`0x35f0`，name+guid+attrs+size+data；响应 `+0xc/+0x10` 两字段）；
  - `0x8002` GetNextVariableName（`0x3970`，size*+name_out+guid*）；
  - `0x8003`（`0x3d40`，w0 入参，3 个输出指针）；
  - `0x8006` 下发 VarInit 参数（`0x3fb0`，`0x2ac0` 传 `0xb4` B 描述表）；
  - `0x800a`（`0x4220`）、`0x800b`（`0x43f0`，`0x1880` 调 w0=0，Reset/同步路径）；`0x800c`（`0x45d0`，buffer+size）；`0x8014`–`0x8018`（`0x4880/0x4b30/0x4ea0/0x5140/0x5370`）。
- 初始化（`0x2630` driver entry）：`0x8468`（配置/协议初始化）→ `0x2450`（varstore 配置校验与分区查找）→ `0x2a20`（`0x2fb0` 取 `qcom.tz.uefisecapp` AppId 并定位 QseeCom 协议；`0x2c40` 生成 7 槽 VarInit 描述表；`0x3fb0` 以 `0x8006` 下发；用 `0x8000` 读 Qualcomm 组 GUID `882f8c2b-9646-435f-8de5-f208ff80c1bd` 的 `VarTableInit`，非 1 且非 NOT_FOUND 时打印 `Variable Tables Not Successfully Initialized` 并死循环；读 `UefiSecAppLoadAddr`/`UefiSecAppVersion`，`0x8001` 写 `UefiSecAppId`）→ `0x5790`（VariablePolicy 初始化，`EnableVariablePolicyEngine` 配置键）。
- 字符串引用（VariableDxe 内）：`qcom.tz.uefisecapp` 0xa4d2（xref 0x2fcc）、`ScmCmdVar.c` 0xa4e5（0x30b4/0x320c）、`Failed to retrieve App ID for uefisecapp` 0xa4f1（0x314c）、`ScmSlowsyscall() failed, Status = (0x%x)` 0xa51b（0x34b4..0x5524 共 14 处）、`Variable Tables Not Successfully Initialized` 0xa3c2（0x2b50）、`Varstore partition %g - #handles = %d` 0xa1cb（0x221c）、`unsupported varstore!` 0xa2a7（0x2410）、`invalid varstore partition configuration` 0xa2c6（0x251c）、`VarStoreQseeStorId` 0xa2f8（0x254c）。
- VarStoreQseeStorId：由 `0x5bd0`（UEFI Config Lib 协议 ASCII 键读取）读入全局 d388；失败时 `0x859c` 兜底（boot device 5→4、8→0xb，否则 EFI_UNSUPPORTED）。`0x2290` 将 0..11 映射为 4 个 GUID 之一（d048/d058/d068/d078，按 boot device 5/8 选择）或 null：**仅 storId 1/4 有效**（1→bootdev5:d048、8:d068；4→5:d058、8:d078；0/3/5–11 无 GUID）；`0x2450` 先用 `CompareGuid` 校验 d088/d098/d0a8/d0b8 四个 PCD GUID（皆为 `165bd6bc-9250-4ac8-95a7-a93f4a440066`）相等，再用 `0x2160`→`0x5e50` 枚举该 GUID 对应协议句柄并打印 `Varstore partition %g - #handles = %d`，句柄数≠1 返回 EFI_NOT_FOUND。该流程用于向 TA 下发存储描述，不是 UEFI 变量读写的直接路径。StorId 运行时实际值未从镜像读出（配置数据不在镜像内）——**未知**。

## 2. 事实/推断/未知分级

### 事实（静态可复核）
- VariableDxe 的 UEFI 变量服务（Get/Set/GetNext/QueryVariableInfo）全部走 QseeCom TA `qcom.tz.uefisecapp` cmd 6（0x8000/0x8001/0x8002/0x8003 等）。
- uefisecapp TA 含完整 DataStore 管理器与 `qsee_stor_*_sectors` 引用；变量表由 TA 的 DataMgr 管理，带 HMAC/CRC 校验，`TzSyncVarTables` 同步多张表（RT_NV_NS、RT_NV_S、BS_NV_NS、RT_NV_NS_HR、BS_V_NS 等表 ID 字符串）。
- VerifiedBootDxe `SecurityFlag` 通过 UEFI Config Lib ASCII 键读取（非 UEFI 变量）；`RWDeviceState` 逻辑如上；运行日志显示非安全状态 0xC0C54→固定 devinfo。
- `uefivarstore` 中标准组 ConIn/ConOut/ErrOut/HwErrRecSupport 与 Qualcomm 组 RTCInfo/RunCycles 共存于 p2（attrs=0x7）；p0（attrs=0x3）为 MTC/BSPowerCycles；p1（0x27）/p3（0xf）出厂为空；写 BootNext 后重启不消费，与 BDS 经 TA 读 QSEE 存储不符于 uefivarstore 一致。
- uefisecapp 是可静态分析的 ELF（dynsym 保留，249 函数）。

### 推断（高/中置信）
- 高：UEFI DXE 变量库位于 TA 管理的 QSEE storage（RPMB 类）分区，uefivarstore 是 ABL/XBL/DataStore 侧的变量/记录库；两者数据格式同源（VAR2/DStr）但实例不同。
- 中：标准变量 BootNext 未消费的唯一无矛盾解释是存储域分离（非属性/校验/变量策略问题）；“属性/策略过滤”假设需 TA 读到该变量才成立，而 BDS 连读取结果都被 TA 返回 NOT_FOUND 所主导。可验证判据：① 用 Android uid0 修改 uefivarstore 中 Qualcomm 组变量（如 GpuConfiguration/MTC）后重启观察 ABL 行为 vs 修改标准组 BootNext 后 BDS 行为（双轨差异）；② 在 UEFI 阶段直接通过 VariableDxe 的 gRT 写 BootNext（或经 TA 的 QSEECom 接口）看是否被 BDS 消费；③ 观察 logfs 中 ABL 是否在无 UEFI VariableDxe 的情况下仍更新 MTC/RunCycles（确认 uefivarstore 写入者）。
- 中：VerifiedBootDxe `SecurityFlag` bit7 仅在 SCM 安全状态判定为安全时才有机会选 RPMB；本机因非安全状态恒走 devinfo。SecurityFlag 具体 runtime 数值未知（未出现在 FV/uefi 镜像；配置数据不在分析对象内）。

### 未知 / 待设备只读验证
- VarStoreQseeStorId 实际配置值、SecurityFlag 实际配置值、uEFI 变量表在 QSEE storage 中的分区号/容量与 HMAC 密钥来源。
- QSEE storage 到 RPMB 的精确映射（qsee_stor_open_partition 的 partition id/GUID 未在静态中落实）。
- Android 用户态能否直接向 `qcom.tz.uefisecapp` 或 `keymaster` TA 发 QSEECom 命令（访问控制/SELinux/QSEE 权限未验证）；无证据表明标准 UEFI 变量存在 Android 写入路径。
- uefisecapp.img 的签名/认证机制（文件内无签名段；可能由 UEFI 加载器/TZ 的 UefiSecApp 校验，未见证据）。
- `VarStoreQseeStorId` 枚举与 4 个相同 PCD GUID 的实际含义（build-time placeholder 还是运行时 PCD 补丁）未定。

## 3. 对 5 个问题的直接回答

1. **实现/后端**：GetVariable=0x3250(cmd 0x8000)、GetNext=0x3970(0x8002)、SetVariable=0x35f0(0x8001)，全部经 QseeCom→QSEE TA(uefisecapp)；不访问 uefivarstore。StorId 是 Config Lib 键，映射 4 个 varstore partition GUID（d048/d058/d068/d078），驱动启动时只做句柄存在性检查并下发给 TA；DataStore 4 分区×2 bank 的选路不由 VariableDxe 的 RT 路径完成（该层在 TA DataMgr 内；bank 选择由 DStr age/sync 驱动，见 TA `DataMgrOpen` 读取 header/footer，推断按 age/sync 选最新有效 bank）。
2. **SecurityFlag**：Config Lib ASCII 键（0x8d48），4 字节，读失败打印 `Unable to read the security flag` 并返回错误；bit7 在 `0x27b8` 提取，`0x16d8` 处与 SCM 安全状态共同决定 RPMB/devinfo；本机 SCM 返回 0xC0C54（非安全，命中 0x8703 掩码）→ devinfo。RWDeviceState 的 RPMB 分支经 QseeCom 对 `keymaster` TA 发 0x202/0x203（0x2000 B buffer）即 docs/30 的 KM state read/write；devinfo 分支用 0x28d4/0x2a74（block io 分区标签 `devinfo`）。
3. **标准变量在哪 / 为什么**：在 TA 管理的 QSEE storage 变量表（非 uefivarstore）；GpuConfiguration 被 ABL 从 uefivarstore 读，BootNext 走 BDS→VariableDxe→TA 读 QSEE storage，故未命中。假设与判据见 §2。
4. **uid0 写块设备**：能改 ABL 的 uefivarstore 变量（GpuConfiguration 已实证；MTC/RunCycles 等同理），不能改 UEFI DXE 看到的变量；Keymaster 0x202/0x203 是 VerifiedBoot KM state 写入口（且本机不用于变量/不消费），不是标准 UEFI 变量写路径；是否有其他 QSEE 接口可写 TA 变量表未知。
5. **uefisecapp**：ELF64 AArch64 ET_DYN，无 section header、保留 dynsym（370 符号/249 函数），可静态分析；`GetVarstoreHackFlags`/`SetVarstoreHackFlags`=调试标志读写（WR_RD_COMPARE/CACHE_CLEAN），非后端/熔丝选择；`qsee_is_sw_fuse_blown` 唯一直接调用在 0x280 的 fuse id=2 检查/烧写逻辑；`VariablePolicy` 是 TA 内策略引擎（TzVariablePolicy*），不控制存储后端；TA 数据实际经 qsee_stor_read/write_sectors 读写；镜像内无签名段，签名机制未知。

## 4. 可复核 RVA/字符串索引

| 对象 | RVA / 文件偏移 | 说明 |
|---|---|---|
| VariableDxe | 0x18f0/0x1a30/0x1b20/0x1c70 | gRT Get/GetNext/Set/QueryVariableInfo |
| VariableDxe | 0x3250/0x3970/0x35f0/0x3d40/0x3fb0/0x4220/0x43f0/0x45d0/0x4880/0x4b30/0x4ea0/0x5140/0x5370 | SCM cmd 0x8000/2/1/3/6/a/b/c/14/15/16/17/18 |
| VariableDxe | 0x2fb0/0x316c/0x31c8 | 取 uefisecapp AppId/共享缓冲初始化（0x20000 B） |
| VariableDxe | 0x2a20/0x2c40/0x2f20/0x2ac0 | VarInit 0xb4 B 描述表构造与 0x8006 下发；读 VarTableInit |
| VariableDxe | 0x2450/0x2290/0x2160/0x5e50 | VarStoreQseeStorId 读取、GUID 映射、分区句柄计数 |
| VariableDxe | 0xa1cb/0xa2a7/0xa2c6/0xa2f8/0xa30b/0xa3c2/0xa4d2/0xa4e5/0xa4f1/0xa51b | 关键字符串 |
| VerifiedBootDxe | 0x15a4 | RWDeviceState 入口 |
| VerifiedBootDxe | 0x160c/0x1620/0x1668/0x16a8/0x16b0/0x16d8/0x16e8–0x1798/0x17a0–0x1918 | 安全状态检查、SecurityFlag 读取、devinfo/RPMB 分支、0x202/0x203 |
| VerifiedBootDxe | 0x3830/0x3958/0x38ec | SCM 安全状态读取与掩码 0x8703/0x8723 |
| VerifiedBootDxe | 0x4a10/0x4a54/0x27b8 | Config Lib ASCII 查键、SecurityFlag bit7 读取 |
| VerifiedBootDxe | 0x28d4/0x2a74/0x28d4 | read_partition/write_partition(`devinfo`) |
| VerifiedBootDxe | 0x8cfd/0x8d40/0x8d48/0x8d55/0x8fe4/0x900f | 关键字符串 |
| uefisecapp | ELF phoff 0x40, 9 PH; DT_HASH 0x290c0(vaddr), DT_SYMTAB 0x29c58, DT_STRTAB 0x2bf08 | ELF/动态符号 |
| uefisecapp | 0x37b8/0x3adc/0x3974/0x3c9c | ScmCmdProcessGetVariable/GetNext/Set/QueryVariableInfo |
| uefisecapp | 0x96a8/0xa77c/0xbf00/0xd2ec | TzGetVariable/TzSetVariable/TzVariableInitialize/TzSyncVarTables |
| uefisecapp | 0x5148/0x5164/0x20384 | Set/GetVarstoreHackFlags 与全局标志 |
| uefisecapp | 0x2488/0x2c48/0x1368/0x1658 | DataMgrOpen/Init/Read/Write |
| uefisecapp | 0xbe34/0x280 | IsQCSecureBootEnabled；fuse id=2 检查/烧写函数 |
| uefisecapp | 字符串 0x18955 VarTableInit、0x19a5d5 VariablePolicy、0x2d4a?、GetVarstoreHackFlags、qsee_is_sw_fuse_blown（名称表在 0x2bf08 vaddr 起） | 关键符号 |
