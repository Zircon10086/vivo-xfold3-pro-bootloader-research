# 26 · OS4 锁态 helper 上游追踪

> 2026-12-13 · 离线静态分析；手机未连接；未修改任何镜像或分区。
> 对象：`out/abl-os4/pe_fv0__48_lz_0__78_1c.efi`（ImageBase 0，`.text` RVA `0x1000–0xd4fff`）；配套核对 OS4 UEFI FV 中的协议提供者模块。

## 0. 结论摘要

1. OS4 ABL 的 `0x41200` 并不只读一个锁态字节。它返回
   `bool(devinfo_buffer[0x0d] || runtime_flag[0])`；相邻 helper `0x41280` 返回
   `bool(devinfo_buffer[0x0e] || runtime_flag[1])`。启动拒绝分支分别调用它们所在的状态路径；在 `0x78568`，返回值 `w19` 还需与独立的 auth 失败标志 `w21` 同时非零才进入拒绝分支。
2. `devinfo_buffer` 是 ABL 通过 `RWDeviceState` 协议按整块 `0xcc8` 字节读取/写入的全局结构。该协议 GUID 为 `8e5eff91-21b6-47d3-af2b-c15a01e020ec`，在 OS4 UEFI 的 `VerifiedBootDxe` 模块中可找到。模块字符串及调用路径显示其状态后端涉及 `devinfo` 与 RPMB/QSEE；选择条件包括 UEFI 变量 `SecurityFlag`。离线证据不能确认本机运行时实际选中的后端。
3. helper 的第二组输入 `0xeb000+0x8f8/0x8f9` 是 ABL 内存中的运行时字节。全 `.text` 的直接地址读写交叉引用显示：ABL 初始化路径清零它们，另一状态路径设为 1，清理路径再清零；没有发现它们被作为独立持久化记录直接写出的代码。
4. ABL 的 `0x15e90` wrapper 查询 GUID `b0e2199f-2b31-48a8-8ad1-f2b7f7c3dd00`。OS4 UEFI 中该 GUID 位于 `vivoHardwareVersion` 模块；其 `EFI_vivo_GetSecureBootStatus` 方法读取 MMIO 地址 `0x221c8604`，将寄存器非零转换为布尔输出。wrapper 在接口调用失败时则返回 EFI 状态码的低字节，因此调用者单看非零返回值时，不能一概解释为“SecureBoot 状态为 1”。
5. **当前最有证据的来源链**：`RWDeviceState` 提供的整块状态数据 → ABL 全局缓冲的 `0x0d/0x0e` 字节，与 `GetSecureBootStatus` 查询结果派生出的 ABL 运行时标志 → helper 布尔值。当前未发现这条 helper 路径直接读取 `secdata`；这不等于对 ABL/UEFI 所有消费者的穷尽证明。

## 1. helper 与精确读写交叉引用

### 1.1 读取

| RVA | 访问 | 说明 |
|---|---|---|
| `0x41214–0x4124c` | 读取 `0xea000+0xc3d`；仅当其为 0 时再读 `0xeb000+0x8f8` | 输出取逻辑 OR 并规范化为 0/1 |
| `0x41294–0x412cc` | 读取 `0xea000+0xc3e`；仅当其为 0 时再读 `0xeb000+0x8f9` | 与上一 helper 同构 |

OS4 的数据结构以 `x1 = 0xea000+0xc30` 传递给协议时，前两个字节正好对应结构内偏移 `0x0d`、`0x0e`。`0x41200` 与 `0x41280` 都是布尔归并，不是原始字节的直接返回。

### 1.2 ABL 内直接写入者

| 目标 | 写入 RVA | 静态行为 |
|---|---|---|
| `0xea000+0xc3d` | `0x41d10`、`0x42714`、`0x4272c` | `0x41d10` 是状态 setter；另两处在 `0x42700` 分支两侧写入相同的 0 |
| `0xea000+0xc3e` | `0x41e80`、`0x42718`、`0x42730` | `0x41e80` 是配对 setter；另两处写入 0 |
| `0xeb000+0x8f8` | `0x42468`、`0xa9450`、`0xa95b4` | 初始化清零；条件状态路径置 1；清理路径清零 |
| `0xeb000+0x8f9` | `0x4246c`、`0xa9454`、`0xa95b8` | 与前一字节成对更新 |

此表来自对 OS4 ABL `.text` 的 Capstone 反汇编和目标有效地址交叉引用扫描。它覆盖可静态解析的直接地址访问；不能据此排除协议调用对整块缓冲区的读写。

## 2. `devinfo_buffer` 的协议上游

### 2.1 ABL 调用端

- ABL `0x14b40` 是 `RWDeviceState` 调用 wrapper：从 UEFI Boot Services 的 `LocateProtocol` 槽（`[0xd9000+0xcf8]+0x140`）查找 GUID `8e5eff91-21b6-47d3-af2b-c15a01e020ec`，再调用接口 `+8` 的方法；方法参数是模式、缓冲指针和长度。
- 典型读调用：`0x42480–0x42490` 传 `mode=0`、`x1=0xea000+0xc30`、`len=0xcc8`；另一个读调用见 `0x82af8–0x82b04`。
- 典型写调用：`0x42738–0x42754` 将同一 `0xcc8` 字节缓冲以 `mode=1` 送出；setter `0x41cd0` / `0x41e40` 在字段变化时也以 `mode=1` 提交整块缓冲。

### 2.2 UEFI 提供端

- `out/uefi_unpack/pe_root_56180_gz0_8_78830_0.efi` 含同一 GUID，且字符串包括 `VerifiedBootDxe`、`RWDeviceState`、`devinfo`、`SecurityFlag`、`Succeed using devinfo!`、`Succeed using rpmb!`。
- 模块数据表 `0xd180` 的首个方法指针位于 `+8`、值为 RVA `0x15a4`；附近代码将该表与同一 GUID `0xd0b8` 一起交给 Boot Services 注册路径（`0x284c–0x2870`）。这与 ABL wrapper 对接口 `+8` 的调用吻合。
- RVA `0x15a4` 的状态方法读取 UEFI 变量 `SecurityFlag`（变量名引用位于 `0x16a8` 一带），并有 QSEE/RPMB 和 `devinfo` 两类访问/日志路径。方法实现含 `read_partition` / `write_partition` 相关路径。
- **证据边界**：可以确认 ABL 的块状态接口由 `VerifiedBootDxe` 提供，且提供端具备 `devinfo` 与 RPMB 路径；仅凭静态镜像不能确认设备启动时 `SecurityFlag` 的运行时值、是否成功读到变量、实际使用了哪条后端路径，也未把 `0x0d/0x0e` 绑定到厂商文档定义的具体字段名称。

因此，这条链比“直接读某个 `devinfo` 分区偏移”的表述更准确：ABL 从协议返回结构读取字段；协议提供端按条件处理安全状态数据。`secdata` 在现有 helper 及该协议交叉引用中没有作为这两个字段的直接来源出现。

## 3. `0xeb000+0x8f8/0x8f9` 的来源

### 3.1 运行时查询协议

- ABL `0x15e90` 通过 `LocateProtocol` 查询 GUID `b0e2199f-2b31-48a8-8ad1-f2b7f7c3dd00`，再调用接口 `+0x18` 的方法并接收输出字节。
- `out/uefi_unpack/pe_root_18ccf8_gz0_8_3017c8_18.efi` 中该 GUID 位于含 `vivoHardwareVersion` 字符串的模块；方法 `0x1880` 对应 `EFI_vivo_GetSecureBootStatus`，读取 `0x221c8604`，将寄存器值是否非零写入输出参数。
- `0x15e90` 的返回约定需谨慎解释：成功时返回输出布尔值；LocateProtocol 或方法调用失败时，错误处理路径可能返回 EFI 状态码低字节。因而调用者中的 `tst w0,#0xff` 不是对“SecureBoot 布尔值”的无条件可靠解码。

### 3.2 ABL 写入路径

- `0x42440` 进入时将 `0xeb000+0x8f8/0x8f9` 清零。
- 在 `0xa8fc4` 所在路径，`0x15e90` 返回值、`0x41200` 返回值和 `[0xe9000+0xcd8]` 一起控制状态转换。满足相应分支时，`0x41ae0` 分别以 `(index=0,value=1)`、`(index=1,value=1)` 更新 `devinfo_buffer[0x0d/0x0e]`，随后在 `0xa9450/0xa9454` 设置运行时字节为 1。
- 清理路径 `0xa9480` 在相应分支下通过 thunk `0xafe80` 调用 `0x41ae0`，以 value 0 更新两个 devinfo 字节；其后 `0xa95b4/0xa95b8` 清零运行时字节。`0x42714/0x42718`、`0x4272c/0x42730` 也会把缓冲内两个字节置 0，随后该流程以 `mode=1` 提交整块缓冲。
- `0x82a00` 另有一条读入 `0xcc8` 字节状态后，遍历 `0xd8000+0xa98` 描述表并调用 `0x41ae0` 的路径。表项来源/业务语义尚未完全恢复。

这说明 `0xeb...` 这对字节是 ABL 自己维护的当前启动期状态副本，而非已确认的持久票据字段。它们可与设备状态缓冲字段共同决定 helper 返回值，但两者不可合并成同一个数据源。

## 4. 与启动拒绝和解锁鉴权的关系

- OS4 启动决策在 `0x781e0` 调用 `0x41200`，把返回值存入 `w19`；`0x78568` 检查 `w19`，`0x78564` 之前由鉴权路径设置的 `w21` 独立表示 auth 失败。
- 两者同时非零才走 `device is unlock, do not allow boot!` 路径。因此 helper 上游是“当前状态输入”，不是 `IsAllowUnlock` 许可位，也不是 `secure` RSA 票据本身。
- `IsAllowUnlock` 的 `frp` 记录和 `secure` 票据验签仍是另外两条路径；本报告没有发现 `0xea...` 或 `0xeb...` 状态字段可以替代 `secure` 验签的证据。

## 5. 尚未解决与下一步

1. 在 OS4 `VerifiedBootDxe` 内继续还原 `SecurityFlag` 的位定义、读取失败分支和两种后端的精确优先条件；将方法 `0x15a4` 的输入缓冲与 `devinfo` 的实际记录布局对应起来。
2. 沿 ABL `0x82a00` 的 `0xd8000+0xa98` 表追出表项构造者，确认其两列值如何到达 `0x0d/0x0e`。
3. 追查 `0xa8fc4` / `0xa9480` 所在调用接口的调用者与 `0xe9000+0xcd8` 条件来源，以解释状态转换何时触发；不把 `0x15e90` 错误返回等同于硬件状态。
4. 手机回连后，只读记录 OS4 的 `SecurityFlag`、相关启动日志和实际状态读路径，作为静态结论的设备侧验证。当前这些运行时值均为 **unverified**。

## 6. 可复核产物与环境

- ABL：`out/abl-os4/pe_fv0__48_lz_0__78_1c.efi`
- UEFI 提供端：`out/uefi_unpack/pe_root_56180_gz0_8_78830_0.efi`（`VerifiedBootDxe`）
- UEFI SecureBoot 状态协议模块：`out/uefi_unpack/pe_root_18ccf8_gz0_8_3017c8_18.efi`（`vivoHardwareVersion`）
- 工具：Python 3.14、pefile 2024.8.26、Capstone 5.0.7。
- 状态：以上 RVA、GUID 和直接读写点均为本地静态复核；协议运行时后端、SecurityFlag 取值和真实设备状态为 **unverified**。
