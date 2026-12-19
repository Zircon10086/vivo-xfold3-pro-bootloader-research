# 06 · 恢复方案（OS4 → OS5 修复模式期间）

> 2026-11-30 16:45 · 设备当前在 vivo 修复模式，正在自行下载 OS5 恢复包。
> 本方案的目标：**先把设备恢复到可正常启动的官方系统**，再决定是否继续解锁实验。

## 0. 当前状态（事实）

| 项 | 值 |
|---|---|
| 设备状态 | 修复模式，下载 OS5 恢复包中 |
| devinfo | 已恢复原始镜像（0x0d=0x00、0x0e=0x00；0x0f=01、0x90=01、0xca0=01） |
| 最后一次 fastboot 观测 | `current-slot: a`、`unlocked: no`、`secure: yes`；`--set-active` 被拒（Lock State） |
| 系统表现 | 卡第一屏（Android logo）且过热；recovery 自检报 `System check FAIL`（`--mount System fs_type invalid`） |
| 9008 | 无公开可用签名 firehose；**不要指望 EDL 救砖** |

## 1. 第一阶段：让官方修复完成（现在）

1. **不要断电、不要拔线、不要按音量键**，等修复模式下载并刷完。
2. 记录修复模式显示的目标版本（大概率 OS5 `PD2337B_A_15.1.19.1` 或更新）。
3. 刷完后设备会自动重启；如果进入系统，记录：
   - 构建号 `ro.build.display.id`
   - `fastboot getvar unlocked`（应为 no）
   - `ro.boot.flash.locked`、`ro.boot.verifiedbootstate`（应为 1 / green）
4. 如果修复后仍卡 logo/fastboot：
   - 再进一次修复模式重试；
   - 仍失败则用 PC 上的 vivo 降级工具 + 本地 OS4 全量包重刷（见第 4 节）。

**验收标准**：能进系统、能进 recovery、fastboot 变量正常，三者至少满足前两项。

## 2. 第二阶段：本地 OS4 包分析（已完成的主体）

OS4 包：`rom/PD2337B_A_14.0.18.7.W10.V000L1-update-full.zip`
- 大小 7,718,080,693 B；SHA256 `b78c22be7d0692c5a98ffeefa51be5f827811f2257fc0637da0bfd802f94f240`
- payload 已解出并校验通过（`FILE_HASH` 匹配），共 41 个镜像，位于 `rom/os4/images/`

### 2.1 引导链镜像（fastboot 可直接刷）

| 镜像 | 大小 | SHA256（前 16 位） |
|---|---|---|
| boot.img | 100,663,296 | `9590ad9aa7674c2b…` |
| init_boot.img | 8,388,608 | `b9ac0d4f86d9bdc4…` |
| vendor_boot.img | 100,663,296 | 待补 |
| dtbo.img | 25,165,824 | 待补 |
| vbmeta.img | 8,192 | `ffadb80c9b9b33d8…` |
| vbmeta_system.img | 8,192 | `867d7e3ff5073e8e…` |
| recovery.img | 196,608 KB | 待补 |

### 2.2 逻辑分区镜像（必须 fastbootd 刷）

| 镜像 | 大小 |
|---|---|
| system.img | 6,554,071,040 |
| vendor.img | 2,635,042,816 |
| product.img | 344,145,920 |
| system_ext.img | 276,148,224 |
| vendor_dlkm.img | 68,997,120 |
| system_dlkm.img | 15,310,848 |
| odm.img | 11,649,024 |

> 注意：包内**没有 super.img**，system/vendor 等是独立的逻辑分区镜像；在 bootloader 的 fastboot 里不可见（`partition-size:system` 报 not found），只能在 **fastbootd**（userspace fastboot）里刷。

### 2.3 分析结论

- OS4 与 OS5 的 ABL 结构同源：devinfo magic、0x0d/0x0e 标志、recovery 清数据入口都在。
- OS4 内核 6.1.57 上 99491 临时 root 已验证可用（见 `docs/05-exploit-99491.md`）。
- 设备当前无法启动的原因更偏向 **槽位/system 状态被 fastboot -w/format 弄乱**，而不是 OS4 镜像本身损坏。

## 3. 第三阶段：恢复后的设备基线冻结

恢复成功后，先做一次只读基线，不再改任何东西：

```bash
adb shell getprop ro.build.display.id
adb shell getprop ro.boot.flash.locked
adb shell getprop ro.boot.verifiedbootstate
adb shell uname -r
adb reboot bootloader
fastboot getvar current-slot
fastboot getvar unlocked
fastboot getvar secure
fastboot reboot
```

把结果记录到 `docs/07-post-recovery-baseline.md`。

## 4. 第四阶段：如果官方修复失败，用本地 OS4 重刷

### 4.1 首选：vivo 降级工具（锁定状态可刷）

1. 手机进 fastboot（音量下 + 电源）。
2. 打开 vivo 降级工具（与之前同一个），选 X Fold3 Pro → OS4 `PD2337B_A_14.0.18.7` 包。
3. 等待刷完；不要中途拔线。
4. 刷完先确认锁定状态能进系统。

> 该工具是唯一在「锁定 + 分区状态异常」下验证过可用的刷写通道；手工 fastboot 在锁态会被拒绝。

### 4.2 备选：fastbootd 手工刷（仅在解锁状态下可行）

顺序（解锁后）：

```
fastboot reboot fastboot            # 进入 fastbootd，is-userspace: yes
fastboot flash system   rom/os4/images/system.img
fastboot flash vendor   rom/os4/images/vendor.img
fastboot flash product  rom/os4/images/product.img
fastboot flash odm      rom/os4/images/odm.img
fastboot flash system_ext rom/os4/images/system_ext.img
fastboot flash system_dlkm rom/os4/images/system_dlkm.img
fastboot flash vendor_dlkm rom/os4/images/vendor_dlkm.img
fastboot reboot bootloader
fastboot flash boot_b     rom/os4/images/boot.img
fastboot flash init_boot_b rom/os4/images/init_boot.img
fastboot flash vendor_boot_b rom/os4/images/vendor_boot.img
fastboot flash dtbo_b     rom/os4/images/dtbo.img
fastboot flash vbmeta_b   rom/os4/images/vbmeta.img
fastboot flash vbmeta_system_b rom/os4/images/vbmeta_system.img
fastboot --set-active=b
fastboot reboot
```

不建议再加 `-w / format`；数据清理由 recovery 的「清除所有数据」完成。

## 5. 第五阶段：解锁实验的受控计划（只有在设备稳定后才考虑）

### 5.1 先补证据（推荐）

- 反汇编 6.1 ABL，确认它读 devinfo 的哪些字节、是否有第二状态源（RPMB DeviceInfo）、critical 位语义。
- 没有这一步，不再写 devinfo。

### 5.2 如果必须做实验（风险自担）

| 步骤 | 内容 |
|---|---|
| A | 只写 `0x0d=0x01`，**不写** `0x0e`（排除 critical 位非法假设） |
| B | 写之前先确认 recovery 可用；写完立刻关机，硬件键进 recovery，看是否出现修复屏 |
| C | 出现「fastboot + unlocked: yes」立即停止，回刷原始 devinfo |
| D | 每次实验前备份 devinfo、记录 fastboot 变量与屏幕表现 |

### 5.3 停止条件（任一命中即停）

- 连续两次出现「fastboot + unlocked yes」且无修复屏；
- 出现无法进入 recovery；
- 出现 tamper fuse 相关提示或 `SetFuse` 失败日志；
- 设备开始异常发热/反复重启。

## 6. 资产清单（恢复/回滚用）

| 资产 | 位置 |
|---|---|
| OS4 全量包 | `rom/PD2337B_A_14.0.18.7…zip` |
| OS4 解包镜像 | `rom/os4/images/` |
| OS5 全量包（升级用） | `rom/PD2337B_A_15.1.19.1…zip` |
| devinfo 原始镜像 | `docs/profiles/devinfo.before.img`（sha256 `1d477375…`） |
| 99491 提权资料 | `docs/05-exploit-99491.md`、`out/profile-pd2337-6.1.57.txt` |
| 设备基线 | `docs/01-device-baseline.md` |

## 7. 明确不要做的事

- 不要在 fastboot 里用 `-w`、`format`、`erase metadata` 代替 recovery 清数据。
- 不要在锁定状态下反复 `--set-active`（会被拒绝，且无意义）。
- 不要在未确认 ABL 行为前再次写 devinfo。
- 不要把其他机型的 devinfo/boot 刷进来。
- 不要指望 9008（vivo EDL 需签名 firehose，公开不可得）。

## 8. 决策点

1. 官方修复完成后，设备是否回到可启动的 OS5？→ 是：冻结基线，暂停解锁实验；否：走第 4 节重刷。
2. 是否继续 devinfo 解锁？→ 建议先补 ABL 证据；否则只做 0x0d-only 的受控实验，并接受不可逆风险。
