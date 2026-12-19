# 27 · OS4 `frp` 命名记录装载路径

> 2026-12-14 更新：已完成手机只读转储；未修改镜像或分区。
> 范围：OS4 ABL 中 `IsAllowUnlock` 的 `frp` 记录查找、记录读取和返回位提取。

## 0. 结论摘要

1. OS4 ABL 在 `0xa88f8` 把 UTF-16 记录名 `frp`（RVA `0xc9ae8`）传给通用查找函数 `0xa5a88`；**查找函数没有按 GPT 分区名打开 `frp` 分区**。
2. `0xa5a88` 遍历 ABL 的变量/记录存储句柄表 `0xde000+0x268`，通过 UEFI Boot Services 的 `HandleProtocol`（表指针 `0xd9000+0xcf8`，槽偏移 `0x98`）查询 GUID `fe2555be-d716-4686-b9d0-79db5921b70d`，并将请求名与接口 `+0x38` 处的名称比较。该 GUID 也出现在 OS4 UEFI 的 `VariableDxe` 模块中。
3. 命中后，ABL 通过返回记录对象上的读取回调取出数据，按记录长度分配缓冲区，再读取记录内容。成功路径取数据最后一个字节，计算 `last_byte & 1`，写入 `0xf5000+0x1e8`，该状态随后以 `IsAllowUnlock` 名称打印。
4. 旧转储索引标为 `frp MISSING`，但 2026-12-14 设备侧 `/dev/block/by-name/frp` 实际存在并指向 `/dev/block/sda5`；该节点为 `system:system`、`0600`，dump-only euid=0 且未补充 capability，仍未能读取其内容。因此“索引 MISSING”不能再作为“物理分区不存在”的证据。
5. ABL 能证明 bit 0 被映射为 `IsAllowUnlock`；仓库中没有厂商文档定义其规范性业务语义。不能仅凭名字认定它就是 Android Factory Reset Protection 状态，更不能把它等同当前锁态或有效解锁票据。

## 1. 静态调用链

### 1.1 从 `frp` 名称到通用记录查找

调用点 `0xa88f8–0xa890c` 的关键参数：

```text
0xa88f8  adrp x0, #0xc9000
0xa88fc  add  x1, sp, #0x108       ; 输出记录对象
0xa8900  add  x0, x0, #0xae8       ; x0 = 0xc90ae8（UTF-16 "frp"）
0xa8904  add  x2, sp, #0x78        ; 输出存储句柄
0xa890c  bl   0xa5a88
```

`0xa5a88` 不是 GPT `FindPartition` 路径，而是存储记录注册表查找：

- 注册表基址 `0xde000+0x268`；外层项步长 `0xc08`，每项的子项记录数位于其 `+0xc00`。
- 记录名查询使用 GUID `fe2555be-d716-4686-b9d0-79db5921b70d`。每个候选句柄通过 `HandleProtocol(handle, GUID, &interface)` 取接口，再比较请求字符串与 `interface+0x38` 处的名称。
- 命中后返回对应记录对象和存储句柄。调用端使用记录对象的长度字段分配缓冲区，再调用对象 `+0x18` 的回调读取内容。
- 同一查找函数也用于其他命名记录，例如 `secure`，进一步说明这是通用记录接口，而非专门的物理 `frp` 分区读取例程。

### 1.2 值如何成为 `IsAllowUnlock`

成功读取记录后，`0xa89ec–0xa8a44` 的关键步骤为：

```text
读取记录数据长度
分配缓冲区
调用记录对象 +0x18 的读取回调
last = data[length - 1]
IsAllowUnlock = last & 1
```

其写入点为 `0xa8a44: str w8, [x19,#0x1e8]`，`x19` 指向 `0xf5000` 状态区。日志读取点 `0xa8954` 使用同一字段并打印 `IsAllowUnlock is %d`。该调用链证明的是 ABL 的字段映射；**bit 0 的厂商规范定义、写入者和运行时值仍未确认**。

## 2. 与本机分区和变量存储的关系

- 旧 `device_dump/index.txt` 中 `frp MISSING`，但设备侧只读基线显示 `/dev/block/by-name/frp -> /dev/block/sda5`；`device_dump/readonly-20261214-1/vivo_dump-20261214-1/index.txt` 仍为 `frp MISSING`，原因是直接读取权限不足，不能据此排除该节点。
- ABL 记录查找以名字和变量/记录存储协议句柄为入口，没有在该调用链上按 `"frp"` 查 GPT 分区或直接读某分区 LBA。
- ABL 中查找 GUID `fe2555be-d716-4686-b9d0-79db5921b70d` 的字节序与 OS4 UEFI `VariableDxe` PE 中该 GUID 一致；该模块对注册存储句柄调用同一 GUID 的接口，并处理变量名/记录名。
- 因此，当前最准确的表达是：**ABL 的 `frp` 读取调用链是变量/记录存储协议查找，而设备侧另外存在一个名为 `frp` 的 block symlink；两者是否为同一后端对象尚未证明。** 变量存储协议背后使用 `uefivarstore`、RPMB 或其他后端，需继续追 UEFI 存储服务的选路/初始化。

## 3. 与用户提供的公开 CVE 线索

本轮用 CVE 列表作代码定位线索，没有据其推定本机 OS4 一定受影响。用户列出的分区校验类事项与本次确认的 `0xa5a88` 路径应分开：这条路径是按记录名遍历存储句柄，并未直接解析 GPT 分区表或按 `frp` 分区名访问块设备。Fastboot 命令、显示设置及分区表项问题也不能仅凭功能相邻就与 `IsAllowUnlock` 的 `frp` 记录关联。

若后续逐项比对 CVE，应先取得对应补丁/受影响版本，再把补丁函数映射到本地 OS4 PE；当前尚未完成此类 CVE-to-RVA 对照。

## 4. T2 判定与未决项

| 问题 | 本轮结论 | 证据级别 |
|---|---|---|
| ABL 如何装载 `frp`？ | `0xa88f8` → `0xa5a88` → 存储句柄/GUID 接口 → 按接口名称命中 → 记录回调取值 | 静态确认 |
| 是否直接读取物理 `frp` 分区？ | 不是该 ABL 调用链的读取方式；设备侧另有 `/dev/block/by-name/frp`，内容尚未读出 | 调用链静态确认；后端未验证 |
| 最终后端是否为 `uefivarstore`？ | 未决；`uefivarstore` 存在，但记录句柄的实际绑定/选路未完成 | 未验证 |
| bit 0 的代码语义？ | `last_byte & 1` 被写作 ABL `IsAllowUnlock` | 静态确认 |
| bit 0 的厂商/业务规范语义？ | 未在本地固件文档中找到定义；不可据此认定为“绕过鉴权”或当前解锁状态 | 未决 |

## 5. 下一步

1. 沿 `0xde000+0x268` 注册表的构造与 UEFI `VariableDxe`/变量存储协议初始化继续追踪，确认 `frp` 命中时具体的存储句柄及其后端选择。
2. 离线核对 OS4 的 UEFI 变量后端代码与 `SecurityFlag` / RPMB 条件；区分“可访问的变量库”与“实际运行时命中的 `frp` 记录”。
3. 手机回连后仅做只读记录：设备侧 `uefivarstore`、相关变量/启动日志及分区清单；不要只凭 `frp` 名称或变量内容推导 bit 的厂商语义。

## 6. 可复核产物

- ABL：`out/abl-os4/pe_fv0__48_lz_0__78_1c.efi`
- UEFI `VariableDxe`：`out/uefi_unpack/pe_root_56180_gz0_8_c3a18_8.efi`
- 分区清单：`device_dump/index.txt`
- 工具：Python 3.14、pefile 2024.8.26、Capstone 5.0.7。
- 状态：RVA、调用参数、协议 GUID、`frp MISSING` 和 `uefivarstore OK` 均由本地静态产物复核；运行时句柄/后端、bit 的官方语义为 **unverified**。
