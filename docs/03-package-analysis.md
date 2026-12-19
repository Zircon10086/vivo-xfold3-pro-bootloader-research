# 03 · 系统包与 ABL 分析（PD2337B）

> 2026-11-30 · 只读分析。设备已运行目标系统，但**尚未尝试任何写入**。

## 1. 系统包

| 项 | 值 |
|---|---|
| 文件 | `PD2337B_A_15.1.19.1.W10.V000L1-update-full.zip` |
| 大小 | 8,712,335,541 B |
| SHA256 | `94c87de7a8d619c21b32cb32e61ab1dae9601010790fc766e3a440e34c830060` |
| MD5 | `ba281cf46207190871fc89560554913d` |
| payload.bin | 8,704,119,327 B |
| payload SHA256 | `72bdbbd92d9e8880f046a73a5dac10149311e47c84564233facfc729ddba6e7f`（与包内 `FILE_HASH` 一致 ✅） |
| 解出镜像 | 38 个（boot/init_boot/vendor_boot/abl/xbl/tz/vbmeta/*_dlkm 等） |
| 内核 | `6.1.124-android14-11-maybe-dirty`（clang 17，Android 15） |

包内结构：`payload.bin` + `payload_properties.txt` + `care_map.pb` + `apex_info.pb` + `oem_zip/*`（运营商定制）+ `META-INF`（otacert 等）。

## 2. ABL 结构

| 项 | 值 |
|---|---|
| `abl.img` | 401,408 B，ELF32，LOAD off=0x1000 filesz=0x60000 vaddr=0x9fa00000 |
| SHA256 | `6d98dcb402b6be3d3fba3125a42a53141cdc4ac4921a6945c843b8c36e36fa81` |
| 固件卷 | `_FVH` @0，len 0x60000；FFS 0x48 size 0x54f03 |
| 压缩段 | GUID `EE4E5898-3914-4259-9D6E-DC7BD79403CF`（LZMA），dataoff 0x18 |
| 解压 | 7,229,768 B 内层 FV |
| LinuxLoader PE | `.text` VA 0x1000 / 0x95000，`.data` 0x96000 / 0x22000，`.reloc` 0xb8000 |
| 反汇编 | `out/abl/linuxloader.dis`（151,809 行，llvm-objdump） |

## 3. 解锁相关证据

- 字符串齐全：`ANDROID-BOOT!`、`Device is unlocked, Skipping boot verification`、
  `bbk unlock_vivo`、`bbk lock_vivo`、`vivo_bsp unlock_vivo`、`vivo_bsp lock_vivo`、
  `get_unlock_ability: %d`、`flashing get_unlock_ability`、`device is unlocked , rebooting edl`。
- magic 字符串 VA：`0x7f4ab`（PE 文件内偏移同值）。
- magic 比较的参数准备点：`0x1ed94`（`mov w2,#0xd` + `adrp x1,0x7f000` + `add x1,x1,#0x4ab` + `ret`）；
  调用者 `0x1e068`（CompareMem 调用 `0x1a854`，命中后进入 devinfo 解析）。
- devinfo 初始化/修复路径（`0x1e0b8` 起）：
  - `x20 = 0xac5f0`（ABL 全局 devinfo 缓冲）
  - `0xcc8` 字节长度（3272）
  - `strb wzr, [x20,#0xd]`、`strh wzr, [x20,#0xe]`、`strb #1, [x20,#0x90]`
  - 另一分支 `strb #1, [x20,#0xf]`
  → **偏移 0x0d / 0x0e / 0x0f / 0x90 与 PD2266 完全一致**。
- 尚未确认：devinfo 是否带校验（ABL 里存在按字节累加的循环，但尚未证明作用于 devinfo）。

## 4. 设备实测

| 项 | 值 |
|---|---|
| 机型 | PD2337 / V2337A（X Fold3 Pro） |
| 当前系统 | `PD2337_A_15.1.19.1.W10.V000L1`（Android 15 / SDK 35） |
| 内核 | `6.1.124-android14-11-maybe-dirty` |
| 槽位 | `_a` |
| `ro.boot.flash.locked` | 1 |
| `ro.boot.verifiedbootstate` | green |
| `ro.boot.vbmeta.device_state` | locked |
| `ro.boot.secureboot_enable` | 1；`veritymode=enforcing` |
| fastboot | `unlocked: no`，`current-slot: a` |
| root | 无（`su` 不存在） |

## 5. 与 PD2266 的差异（重要）

| 项 | PD2266（X Fold 2） | PD2337B（X Fold3 Pro） |
|---|---|---|
| 内核 | 5.15.137 / 5.15.178 / 5.15.197 | **6.1.124** |
| ABL 大小 | 16 MB（LOAD 4 MB） | 401 KB（LOAD 384 KB） |
| GhostLock 适配 | 已验证（tagB 问题 5.15 特有） | **未知**：需要 6.1.124 的 profile，且 vivo 探针行为需实测 |
| 已有 profile 库 | 5.15.137 等 | GhostLock 仓库有 6.1.115/118/138/145，**没有 6.1.124** |

## 6. 结论与下一步

1. 包与 ABL 结构层面：**PD2337B 与 PD2266 高度同源**（同样 magic-only 比较路径、同样的 devinfo 偏移与命令字符串），路线大概率适用。
2. 真正的不确定点转移到了 **root**：6.1.124 内核需要新的 GhostLock profile，且 vivo 可能仍有 `vr.ko` 探针（需要 W1c）。
3. 下一步（按顺序）：
   - 确认 recovery 是否有独立「清除所有数据」（用户目视）。
   - 尝试为 6.1.124 生成/匹配 GhostLock profile，并在设备上跑一次（不写 devinfo）。
   - root 可用后再读 `devinfo` 验证布局与校验，然后才谈写入。
