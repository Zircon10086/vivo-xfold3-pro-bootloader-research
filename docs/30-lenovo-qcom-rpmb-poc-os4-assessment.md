# 30 · Lenovo Qcom RPMB PoC 与 Vivo X Fold3 Pro OS4 适用性

> 2026-12-13 · 仅离线静态分析；手机未连接；未执行 PoC、未改 GPT、未写分区或 Keymaster 状态。  
> 外部源码固定快照：`wnduddld0513/Lenovo-Qcom-RPMB-PoC`，HEAD `cb4416050204c09191fe3f803d4f2a79335fd73f`。  
> 本地对象：OS4 `keymaster_a`、`tz_a`、`devinfo`、ABL PE 与 UEFI `VerifiedBootDxe`。

## 0. 判定摘要

这是一个有价值的**同构 Keymaster 状态 API 线索**，不只是“同为 SM8650”的平台类比：

1. PoC 的 command ID `0x202/0x203` 在本机 OS4 Keymaster 的函数表中有精确对应：表基址 VA `0x5d570`，index 23 的 handler 为 `0x19f74`，index 24 为 `0x1a288`。OS5 对应 handler 为 `0x1a3ec` / `0x1a700`。
2. OS4 这两个 handler 继续调用 `qsee_stor_read_sectors` / `qsee_stor_write_sectors`，并使用由 QSEE Storage 初始化的 KM 分区句柄 `0x5e600`。因此“Keymaster 设备状态读/写 API”已由静态表项和调用链确认；该句柄实际连接的安全存储后端与运行时写入策略仍未验证。
3. PoC 使用的 `ANDROID-BOOT!` / DeviceInfo 字段布局与本机 `devinfo.img`、ABL `RWDeviceState` 缓冲和锁态 helper **结构相符**：`unlocked` 与 `critical_unlocked` 都在 magic 后偏移 `0x0d/0x0e`。这不证明 Keymaster TA 状态对象与 ABL 实际读取对象相同。
4. 但这没有证明 PoC 可直接解锁 Vivo。它默认依赖 GPT 改名后进入 `NO_AVB`；本机已追踪的镜像验证路径在 `Is_VERIFIED_BOOT_2` 返回 0 时走错误返回。它还要求目标接受 AOSP RSA-4096 testkey recovery，并要求精确匹配设备/固件的 EDL programmer；这些条件在 Vivo OS4 上均未得到证据支持。
5. 更关键的是，本机 ABL 将“当前已解锁状态”与 `secure` RSA auth 失败结果分开检查。修改 `KM_DEVICE_STATE` 的两个标志，不会自动生成有效 `secure` 解锁票据。该 PoC 代码中没有发现 Vivo `secure` 票据签发或 `hedgehog` 私钥能力。

**结论：** 本机 OS4/OS5 有与 PoC command ID 对应的 Keymaster state handler，OS4 静态调用链进入 QSEE Storage KM partition sector read/write，并受 RPMB enablement 初始化门控。这是强静态代码匹配，但不是设备上的可写性验证；尚未证明这个 KM partition 就是 ABL `RWDeviceState` 的实际状态源，也未验证 testkey recovery、`NO_AVB` 或最终解锁效果。它值得列为设备侧只读验证的优先候选，离线结果不足以直接移植写入流程。

## 1. PoC 实际依赖与设备边界

该固定源码快照的 README 明确将正式支持范围限定为 Lenovo TB520FU，并要求特定固件/bootloader 条件、匹配型号与固件的 `xbl_s_devprg_ns.melf`、以及 AOSP RSA-4096 testkey 签名且能提供 root ADB 的 recovery。它的工作流通过 EDL 备份/改写 Primary 与 Backup GPT、临时写入 recovery、设置 `misc` BCB，再从 Keymaster TA 读取/写入 RPMB-backed 状态。

它宣称把 `vbmeta_a/b`、`pvmfw_a/b` 改名后，ABL 会以 `NO_AVB` 启动。这是该项目对其目标固件的行为声明，不可从 SoC 型号推导到 Vivo：

- 本机 ABL `0x76a74` 先检查 `vbmeta_a`，缺失后只回退检查 `vbmeta`；不会检查 `vbmeta_b`。
- 包装器 `0x76ad8` 把结果编码为 `0` 或 `2`。在本机已追踪的 `0x7a9c8` 验证路径中，结果为 0 会返回错误状态 `0x8000000000000003`，不是 `NO_AVB` fail-open。完整启动状态机仍未穷尽，但 PoC 所依赖的关键分支与本机现有证据相反，见 [`docs/28`](28-cve-2026-24090-os4-abl-match.md)。
- 本机启动链镜像使用 Vivo 证书链；尚无 AOSP testkey 被本机 ABL/UEFI 接受的证据。PoC 的 testkey recovery 不能仅因芯片相同就视为可启动。
- PoC 的 EDL 写入要求 exact Firehose loader。本仓没有 Vivo 匹配 loader；项目记录指出 EDL 需要签名 firehose。内核 root 可做块设备访问，不等同于可在 EDL 下使用该 Lenovo 工具。

## 2. 本机 Keymaster API / QSEE Storage 调用链

### 2.1 PoC 侧

固定源码快照中：

- `src/native/qcom_state_probe.c` 定义读命令 `0x202`、写命令 `0x203`，并以共享缓冲区指针和长度传递完整 state image。
- `KnownFields.cs` 将 `ANDROID-BOOT!` 后 `+0x0d` 标为 `Unlocked`、`+0x0e` 标为 `Critical unlocked`。
- `StateEditorModel.SetByte()` 支持任意字节编辑；`RuntimeStateLayout.ValidateCandidate()` 验证结构和字段取值范围，但不要求这些解锁标志与原 baseline 相同。`AutomaticWorkflow.ApplyStateImageAsync()` 最终将完整候选镜像交给 `qcom_state_probe --write-image`。因此实现层面并非“只能改 PRC/ROW”；README 所称 Region conversion 是其主要工作流，不是代码的唯一可编辑字段。
- 仓库自带的 `RuntimeStateLayoutTests` 用合成 byte array 构造 `ANDROID-BOOT!` 样本；这些测试只验证解析/布局校验，不是 Vivo 设备或 Keymaster TA 的运行时测试。

### 2.2 Vivo OS4 / OS5 本地产物

- `keymaster_a.img` 是 ELF64/AArch64，大小 524,288 B；其前 425,984 B 与 OS4 package `keymaster.img` 完全一致。`keymaster_b.img` 前 425,984 B 与 OS5 package `keymaster.img` 完全一致。`tz_a.img` 的有效前缀也与 OS4 包内 `tz.img` 一致。
- OS4/OS5 Keymaster ELF 均含 `READ_KM_DEVICE_STATE`、`WRITE_KM_DEVICE_STATE`、`KM_NEW_READ_KM_DEVICE_STATE`、`KM_NEW_WRITE_KM_DEVICE_STATE` 与 `is_unlocked: %u` 字符串。
- OS4 函数表由 `0x2acac` 返回数量 `0x5c`、由 `0x2acbc` 返回地址 `0x5d570`。按 16 字节 entry 解析后，index 23 是 `{id=0x202, flags=0x100, handler=0x19f74}`，index 24 是 `{id=0x203, flags=0x100, handler=0x1a288}`。OS5 对应 entry handler 分别是 `0x1a3ec` 与 `0x1a700`。这是 PoC 读/写 command ID 到本机处理函数的直接表项匹配。
- PoC request 为 16 字节：`cmd_id` @0、shared-buffer pointer @4、buffer size @12；response 为 12 字节。OS4 state handlers 的相应分支按相同长度与字段位置解析，并要求 response capacity 至少 12 字节，ABI 结构相符。
- OS4 read handler `0x19f74` 经 helper `0x1c9ac` 调 PLT `0x3c0`；该 GOT/PLT 槽绑定 `qsee_stor_read_sectors`，并使用全局 handle `0x5e600`。OS4 write handler `0x1a288` 经 helper `0x1ca50` 调 PLT `0x3d0`；该槽绑定 `qsee_stor_write_sectors`，同样使用 `0x5e600`。
- 初始化路径先调用 `qsee_query_rpmb_enablement`（PLT `0x400`），再初始化 QSEE storage（PLT `0x410`）。`0x1d4a0` 将 numeric partition ID `0x4b4d3232` 传给 `qsee_stor_open_partition`（PLT `0x420`），返回 handle 写入 `0x5e600`；若 open 失败则尝试 `qsee_stor_add_partition`（PLT `0x430`）并重试。周边状态消息标注该对象为 KM partition。可确认该路径受 RPMB enablement 流程门控并使用 QSEE Storage sector API；**设备实际后端与写入授权状态仍未 runtime 验证**。
- 本机 `device_dump/devinfo.img` 大小 0x1000，偏移 0 有 `ANDROID-BOOT!`，`+0x0d/+0x0e` 两字节当前为 0。ABL 通过 `RWDeviceState` 协议以 0xcc8 字节读取状态；helper `0x41200/0x41280` 分别消费缓冲偏移 `0x0d/0x0e`。PoC 的布局与本机结构相符，详见 [`docs/26`](26-os4-lock-state-upstream.md)。
- 本机 `VerifiedBootDxe` 有 `devinfo` 与 RPMB/QSEE 两种状态处理路径，选择涉及 UEFI 变量 `SecurityFlag`。离线静态分析尚不能确定目标设备当前实际采用哪个后端，也不能证明 Keymaster 的 `KM_DEVICE_STATE` 写入就是 ABL `RWDeviceState` 读取的同一状态对象。

## 3. 对最终解锁目标的约束

本机 ABL 的拒绝路径把 `w19` 当前状态与 `w21` auth 失败标志分开处理；二者同时非零时进入 `device is unlock, do not allow boot!` 拒绝分支。`secure` 是另一条命名记录读取/验签路径：记录长度须为 `0x400`，再经 RSA-2048 `hedgehog` verifier。PoC 没有对应的 Vivo `secure` record writer、`hedgehog` 私钥或有效签名票据实现。

所以，结构匹配只说明：Keymaster TA 可能提供可读写的设备状态对象，且其前部字段与 ABL 的状态结构相符。它不证明：

1. 该 write 方法在 Vivo 的锁态启动条件下会成功；
2. 写入对象等同 ABL 当前实际选择的 `devinfo`/RPMB 后端；
3. 置 `unlocked`/`critical_unlocked` 为 1 会通过 `secure` RSA auth；
4. 写入后状态能让 OS4 ABL 加载未签名 recovery，或跨正常重启保持为解锁。

特别是 `secure.img` 全零并不能说明 Keymaster state 也是空，也不能说明二者是同一个存储对象；当前只确认了 ABL 有独立 auth 记录读取与验签控制流。

## 4. 继续验证的唯一有价值方向

本轮离线分析已确认 command table → state read/write handler → QSEE Storage KM partition 的静态调用链。剩余关键问题是该 KM partition runtime state 是否与 ABL `RWDeviceState` 的状态源相同。设备回连后，先进行只读核对：

1. 确认手机正在运行的 OS4 `keymaster_a` 与本地镜像一致，并记录 QSEE/Keymaster TA 版本和 `KM_DEVICE_STATE` 只读调用返回码。
2. 在不写入状态的前提下，取得两次全量 state readback，核对尺寸、magic、`+0x0d/+0x0e` 与当前 `devinfo.img`；检查其是否与 ABL `RWDeviceState` 返回内容逐字节一致。
3. 只读确认 `SecurityFlag` 以及 VerifiedBootDxe 选中的存储路径。若两个读接口返回不同对象，停止移植该 writer 路径；若相同，也只证明数据源关联，不证明 auth 可绕过。
4. 不运行 Lenovo 仓库的 EDL/recovery/GPT 写入工作流；其设备资产和 AOSP testkey trust 前提不是 Vivo OS4 已验证的条件。

## 5. 证据状态

| 项 | 状态 |
|---|---|
| 上游源码固定版本及 README 兼容条件 | **verified（静态源码）** |
| OS4/OS5 Keymaster 表项将 `0x202/0x203` 映射到 PoC 对应 handler，request ABI 相符 | **verified（静态表项/函数/ABI 对照）** |
| OS4 handlers 经 QSEE Storage KM handle 读写 sectors，初始化受 RPMB enablement 流程门控 | **verified（静态调用链；具体硬件 backend 未验证）** |
| `ANDROID-BOOT!` 与本机 `devinfo`/ABL 字段偏移相符 | **verified（静态结构匹配）** |
| QSEE Storage KM handle 在 Vivo 运行时对应的 RPMB/受保护介质 | **unverified（需设备只读）** |
| Keymaster state 与 ABL 实际 `RWDeviceState` 后端为同一对象 | **unverified（需设备只读）** |
| 状态 write 在本机能通过 VerifiedBoot/Keymaster policy | **unverified（未执行）** |
| PoC `NO_AVB` 分支在本机可启动 root recovery | **当前静态证据不支持** |
| 绕过 `secure` RSA auth 并跨重启持久解锁 | **无证据；未完成** |

## 6. 可复核输入

| 本地产物 | 大小 | SHA-256 | 用途 |
|---|---:|---|---|
| `out/images/os4/keymaster.img` | 425,984 B | `65a286448b0b1df3414c42eb924efc2b733aa06b6f73152133cfe0e13a9e2693` | OS4 包内 Keymaster ELF |
| `out/images/os5/keymaster.img` | 425,984 B | `8fd56998473cf9c641bc315a85e28d0d961b041b91827dcae6deca2ffbeb68c0` | OS5 包内 Keymaster ELF |
| `device_dump/keymaster_a.img` | 524,288 B | `ca844ca376268f9adca5e5f965ce8b07ccd26162a223cb23ca58effe121a4506` | 有效前缀 425,984 B 与 OS4 包内镜像相同 |
| `device_dump/keymaster_b.img` | 524,288 B | `6e8c56d686c8a600bfd18e576399f6bcd73994151f9c3134689b0828720e7ee6` | 有效前缀 425,984 B 与 OS5 包内镜像相同 |
| `device_dump/devinfo.img` | 4,096 B | `029ee32d6dc4c877be2205ea42cc002cc6378e6b7519c9c33cc9c11ee88fdc9b` | `ANDROID-BOOT!` / 当前字段快照 |

本轮通过 ELF load-segment 映射解析 command table、检查函数表项和 callsite，并以二进制前缀比较核对 slot A/B 对应构建；只做文件读取，没有执行 TA、PoC 或设备写入。
