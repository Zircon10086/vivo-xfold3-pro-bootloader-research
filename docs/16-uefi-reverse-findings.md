# 16 · UEFI 逆向发现：QcomBds 会处理 BootNext；本机变量后端仍待验证

> 2026-11-30 20:35 · 离线分析（手机未连接）
> 对象：`device_dump/uefi_a.img`（5 MB）解包出的 QcomBds PE 与 `uefisecapp_a.img`

## 1. UEFI 镜像解包结果

- `uefi_a.img` 在 0x1000 处是一个 FV，内含两个 gzip 压缩的 FV 镜像：
  - `gz_root_56180_0.bin`（3.8 MB）
  - `gz_root_18ccf8_0.bin`（6.2 MB）
- 解压后提取出大量 DXE 驱动 PE（ARM64），其中包括：
  - `pe_root_56180_gz0_8_342528_8.efi` = **QcomBds**（126,976 B）
  - `pe_root_56180_gz0_8_78830_0.efi` = 含 `verifiedboot` 字符串
  - 其他 PE 驱动若干

## 2. QcomBds 的 BootNext 处理（关键证据）

在 QcomBds 中定位到 BootNext 处理函数（0x21c0–0x2270）：

```
0x21c0  adrp x0, 0x16000; add x0, x0, #0xb4a   ; "BootNext" (UTF-16)
0x21dc  bl 0x3bfc                                ; GetVariable(BootNext)
0x21e0  tbnz x0, #0x3f, ...                      ; 失败跳走
0x21ec  ldr x8, [x29,#-0x10]; cmp x8, #2         ; 大小必须 2
0x21f4  b.ne 0x2348                              ; 否则 assert "BootNextSize == sizeof(UINT16)"
0x21f8  ... SetVariable("BootNext", attrs=6, NULL, 0)   ; 删除 BootNext
0x2224  ldrh w3, [data]                          ; 读出 Boot#### 编号
0x223c  bl 0xb0d4                                ; 格式化 "Boot%04X"
0x2240  ... SetVariable("BootCurrent", attrs=6, data, 2)
0x2260  bl 0x93a4                                ; 加载 Boot####
```

即：**静态代码显示 QcomBds 具备读取 BootNext、校验长度、删除它、设置 BootCurrent 并加载对应 Boot#### 的逻辑**；这不单独证明本机运行时变量服务会向该代码提供特定变量值。

## 3. 变量后端判定：旧实验提供线索，但不足以定论

对照实测：

| 观察 | 含义 |
|---|---|
| 重启后 `BootNext` 仍原值存在 | 与 BDS 的 `GetVariable("BootNext")` 未读到该值相一致；仍需按修正后的测试条件复核 |
| 观测期间 `uefivarstore` 哈希未变化 | 该分区没有可见写入；不能单独证明活动变量后端的位置 |
| 当时导出的变量库里未见 `BootCurrent` / `BootOrder` | 现有导出不能证明 UEFI 运行期变量视图与该分区内容一致 |
| `TestVar` 只在分区镜像中可见 | 不能据此判断 UEFI 侧变量服务是否能读取它 |

结论：上述观测与“变量服务没有使用该 `uefivarstore` 分区”的假设相一致，但尚不足以排除测试路径缺陷或证明后端一定是 RPMB。按 [docs/23](23-progress-and-todo.md) §4.B 修正测试后再判定；熔丝状态与后端选择仍属未证实内容。

## 4. 对 efisp 路线的意义

- NekoYuzu 路线依赖两个前提：① debug fuse 未烧断；② 因此 devinfo 解锁状态 + uefivarstore 变量可被利用。
- 本机实测只证明了「uefivarstore 可写」，尚未证明 UEFI 会读它；旧 `BootNext` 实验存在设备路径缺陷，后端判断保持未决。
- “熔丝已烧断”及其与变量后端的关系仍是待验证假设，不能作为已确证的路线结论。

## 5. 下一步（离线可继续）

1. 分析 `uefisecapp_a.img`（ELF，已剥离符号）：定位 `GetVarstoreHackFlags` / `qsee_is_sw_fuse_blown` 的调用点，确认后端选择条件与熔丝位。
2. 分析 ABL 的 `vivo_get_fuse_info!`：看是否能通过 fastboot getvar 或日志读出熔丝状态。
3. 若确认熔丝状态与变量后端选择有关：更新对应路线判定；此前“回到临时 root / 用户态方向”是历史建议，不是当前最终目标。
4. REA 工具当前 MCP 连接没有 `open_binary`（需在 REA_MCP_TOOL_FAMILIES 中加 session 并重启），暂用 llvm-objdump/自写解析器完成上述工作。
