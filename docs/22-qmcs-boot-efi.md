# 22 · 阶段 3：可写 FAT 卷上的 EFI 能否被 BDS 枚举并执行

> 2026-12-03 · 离线准备完成，等设备回连后执行
> 目标：验证 QcomBds 是否会把 `qmcs`（可写 FAT，30 MB）上的 `\EFI\BOOT\BOOTAA64.EFI` 枚举成启动项并执行。
> 若成立，就得到一个**不依赖任何签名**的持久执行点：每次启动先跑我们的 EFI，在内存里处理 LinuxLoader/AVB，再放行 Android。
> **结果边界（2026-12-13）**：本实验最多证明该启动路径的枚举/执行行为；单独命中不证明 Bootloader 解锁鉴权已绕过，也不证明 Bootloader 报告的解锁状态已改变。当前最终验收标准见 `docs/00-charter.md`。

## 1. 假设

QcomBds 是标准 EDK2 BDS 行为：扫描所有 SimpleFileSystem 卷，遇到 `\EFI\BOOT\BOOTAA64.EFI` 就创建 `Boot%04X` 启动项。
`qmcs` 是 FAT、可从 Android root 写入、目前为空 → 是天然的投放点。

## 2. 静态证据（`out/uefi_unpack/`）

| 证据 | 位置 |
|---|---|
| `[QcomBds] Enumerating all boot options` / `Enumerating removable boot options..` / `Enumerating non-removable boot options` | `pe_root_56180_gz0_8_342528_8.efi` |
| `[QcomBds] Adding new boot/driver option Boot%04X, Description: %s` | 同上 |
| `LoadFileFromVolume(Path: %s)` / `LoadFileFromPartition(Path: %s)` / `[MountFatExt] Failed to mount FAT file system` | 同上 |
| **UTF-16 `BOOTAA64.EFI` ×2、`EFI\BOOT` ×2、`\EFI\` ×2** | 同上 |
| `SetupMode Variable does not exist. Will not enable Secure Boot` | 同上 |
| `SimpleFileSystem`×6 / `LoadImage`×5 / `StartImage`×2 / `FatDxe` / `PartitionDxe`×4 | `gz_root_56180_0.bin` |

推断（中高）：枚举逻辑存在，且 Secure Boot 只有在 `SetupMode` 变量存在时才启用；本机变量后端可疑（docs/16），`SetupMode` 很可能不存在 → 未签名镜像不会被拒。

## 3. 实验包（已生成，未上机）

- 载荷：`out/uefi_test/test.efi`（2,560 B）。行为：设置变量 `BootTestRan`（GUID `12345678-9abc-def0-1122-334455667788`，值 `RAN!`）后返回 `EFI_SUCCESS`。**返回是刻意的**——BDS 会继续尝试下一个启动项，Android 仍能启动。
- 镜像：`out/qmcs_efi.img`（31,457,280 B，FAT16，32 KB 保留/2×FAT/512 根目录项/4 KiB 簇）。
  构建：`python scripts/prepare_qmcs_efi.py out/uefi_test/test.efi out/qmcs_efi.img 31457280`
  已校验：根目录 `EFI`(0x10,簇2) → 簇2 `.`/`..`/`BOOT`(簇3) → 簇3 `.`/`..`/`BOOTAA64EFI`(0x20,簇4,2560 B) → 簇4 起始 `4D 5A`（MZ），与 `test.efi` 一致；FAT[2..4] 均为 EOC。

## 4. 执行步骤（设备回连、已提权后）

1. 备份：`dd if=/dev/block/by-name/qmcs of=/data/local/tmp/qmcs.before.img`，记 sha256。
2. 写入：`dd if=/data/local/tmp/qmcs_efi.img of=/dev/block/by-name/qmcs`，回读比对 sha256。
3. 重启，等 `sys.boot_completed=1`。
4. **判定信号**（任一即可）：
   - `logfs`/`logdump` 中出现 `[QcomBds] Adding new boot/driver option Boot####` 且描述指向 `BOOTAA64.EFI`；
   - 或出现 `Booting option %d:(Boot%04X)` 且 `%s` 含 `BOOTAA64`；
   - 或变量 `BootTestRan` 被写入（在 UEFI 侧可读，Android 侧不可读，优先级低）。
5. 结论落盘：命中 → 记「可写 FAT 卷可执行未签名 EFI」，进入"用该 EFI 打内存补丁"的设计；未命中 → 阶段 3 判死，转阶段 1（misc/BCB）。

## 5. 风险与回退

- 该实验**只改 `qmcs`**，不碰 `abl`/`xbl`/`vbmeta`；`qmcs` 不被 Android 挂载，写坏不影响系统启动。
- 若 BDS 把我们的应用当启动项且**不返回**（挂起）：断电重启仍会从 `abl` 正常走 Android（`qmcs` 只影响枚举，不影响 ABL 加载）。
- 回退：从 Android root `dd` 回 `qmcs.before.img` 即可。
- 若设备起不来（极端）：这是 `qmcs` 唯一已知的间接依赖风险，届时应能通过 recovery/官方修复模式处理——但按现有证据，`qmcs` 不参与 Android 启动决策。

## 6. 静态补充：Secure Boot 在这台机器上大概率是关的

在 QcomBds（`pe_root_56180_gz0_8_342528_8.efi`）里定位到 `SetupMode` 的消费点（`0x76d4` 起）：

```
0x76fc  ldr  x8,[x20,#0x988]        ; RuntimeServices
0x7714  ldr  x8,[x8,#0x48]          ; GetVariable
0x770c  sturb w9(=1),[x29,#-0xc]    ; 数据槽默认 1（即"按 setup 模式处理"）
0x7718  blr  x8                     ; GetVariable("SetupMode", <guid>, ...)
0x771c  tbz  x0,#0x3f,#0x7730       ; 成功则跳过打印
0x7728  add  x1,#0x16b ; bl #0xc3b0 ; 打印 "SetupMode Variable does not exist. Will not enable Secure Boot"
0x7750  cmp  w8,#1
0x775c  cset w8, ne                 ; SecureBoot = (SetupMode != 1)
0x776c  blr  x9                     ; SetVariable(...)
0x7774  cmp  w8,#1 ; b.ne ...
0x777c  bl   #0x14990               ; setup 模式分支（不启用 Secure Boot）
```

推断（高）：`GetVariable("SetupMode")` 失败时数据槽保持默认 1 → 按 setup 模式处理 → **不启用 Secure Boot**，随后把 `SecureBoot` 变量写成反映该状态。因此未签名镜像不会被 Secure Boot 挡下。

仍未决：
- `BootOrder` 里是否已有更高优先级项，导致新枚举项排在后面而不被执行（那样只能证明"枚举"，不能证明"执行"）。
- `EfiHash2Protocol`（字符串 @0x16fbb）只在特定路径（FwProvision / measure boot）被查询，还是所有 `LoadImage` 都过它——若后者，未签名镜像仍会被拒。
- `qmcs` 的分区类型 GUID 不是 ESP 类型，BDS 是否仍枚举它（EDK2 通常按 SimpleFileSystem 句柄枚举，Qcom 可能加了过滤）。
