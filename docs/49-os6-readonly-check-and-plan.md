# 49 · OriginOS 6 (16.2.18.6) 只读检查与上机计划

> 2026-12-17 凌晨。设备通过 USB 连接，仅做只读检查；同时在 PC 侧从 `PD2337B_A_16.2.18.6.W10.V000L1-update-full.zip` 解出 OS6 关键镜像到 `out/images/os6/`（未写设备）。

## 1. 设备当前状态（adb 只读）

| 项 | 值 |
|---|---|
| 序列号 / 型号 | `<serial>` / PD2337（V2337A，X Fold3 Pro） |
| 构建 | `PD2337B_A_16.2.18.6.W10`（OriginOS 6，Android 16，SDK 36） |
| 安全补丁 | `2026-08-01`，内核 `6.1.145-android14-11-maybe-dirty` |
| 槽位 | `_b` |
| 启动状态 | `verifiedbootstate=green`、`flash.locked=1`、`vbmeta.device_state=locked`、`veritymode=enforcing` |
| 安全启动 | `secureboot_enable=1`、`securebootkeyver=8` |
| 权限 | shell uid=2000，SELinux Enforcing，无 `su`，无 Magisk/KSU 管理器 |
| 残留 | `/data/local/tmp` 有上一轮 99491/ksu 实验文件（`ksu-run*.log`、`tempnuke*`、`cve99491.*`），`ksu-run13.log` 显示 01:41 那次曾把 KSU inline 模块成功加载（`finit_module=0`、`module live`），但 `ksud install` 失败（`/data/adb/ksu/bin is not a regular directory`）且当前 boot 的 `lsmod` 无 KSU 模块 → 当前**没有 root** |

## 2. OS6 包解包结果（PC 侧，只读）

- zip 9,514,094,254 B / 35 项，`payload.bin` 9,505,736,760 B（v2，block 4096，sig 267 B，manifest 28416 B），41 个分区。
- 已提取 22 个关键分区到 `out/images/os6/`：`abl, xbl, xbl_config, uefi, uefisecapp, tz, hyp, keymaster, aop, aop_config, boot, init_boot, vendor_boot, vbmeta, vbmeta_system, dtbo, featenabler, devcfg, shrm, qupfw, imagefv, pvmfw, recovery`。全部与 manifest 的 `new_partition_info.hash` 校验一致（`match=True`）。
- 解包要点：payload 数据区起点 = `24 + manifest_size + metadata_signature_size`（= 28707）；REPLACE op 的数据是 zstd 压缩（魔数 `28 b5 2f fd`），按 `data_sha256_hash` 校验后 `zstandard` 解压，再按 `dst_extents` 写入。

### OS6 vs OS4/OS5 关键差异

| 镜像 | OS4 | OS5 | OS6 |
|---|---|---|---|
| `abl.img` | 401408 B `b5beaf94…` | 401408 B `6d98dcb4…` | **532480 B `d4e200cb…`**（ELF→PE 782336 B） |
| `vbmeta.img` | 8192 B `ffadb80c…` | 8192 B `cd5148ff…` | **8192 B `cd5148ff…`（与 OS5 相同）** |
| `vbmeta_system.img` | `867d7e3f…` | `812b6524…` | `12413bf1…` |
| `boot.img` | `9590ad9a…` | `b6d0c301…` | `75b1c789…` |
| `init_boot.img` | `b9ac0d4f…` | `49d0196a…` | `ad039329…` |
| `vendor_boot.img` | `6f0a3ea2…` | `6acecd71…` | `8862ca7a…` |

### OS6 ABL（`out/abl-os6/pe_fv0__48_lz_0__78_1c.efi`，SHA256 `8fc276af…`）关键点

- 同样支持 `avb_custom_key`：UTF-16 字符串 0x8cb3c；flash handler 锁态门 0x6bcfc（`Flashing is not allowed in Lock State`）；custom key 分支 0x6bd54、失败 `Flashing avb_custom_key failed`（0x6bdf8）；erase 分支 0x6d1a8/0x6d214；GetUserKey 失败串 `GetUserKey DeviceInfo not initalized`（0x7e33e，引用点 0x1f734，getter 函数 0x1f6c4）；自定义密钥 digest 路径 0x3f3d0（调用 getter，0x40014 调用者）与 0x1f754（`0x4688c` 调用者）。
- 因此 docs/48 的路线在 OS6 ABL 上同样成立（代码层面）。

### OS6 AVB 结构（供构造自签 vbmeta 用）

- 顶层 `vbmeta.img`：alg 1（SHA256_RSA2048）、auth 320、aux 4928、flags 0、rollback 0、release `avbtool 1.3.0`。描述符为 **chain partition**（tag=2=4）：`boot`（pkl 520）、`dtbo`、`init_boot`、`pvmfw`、`recovery`、`vbmeta_system`、`vendor_boot` 等，每个都带 520 B 公钥。
- `boot.img`/`init_boot.img`/`vendor_boot.img` 各自在文件尾有 AVB footer：`boot` orig 37842944、vbmeta_off 0x2417000 / size 1792；`init_boot` orig 2461696、vbmeta_off 0x259000 / size 1664；`vendor_boot` orig 46415872、vbmeta_off 0x2c44000 / size 1600；内嵌 vbmeta 也含 **hash 描述符**（boot/init_boot/vendor_boot）。
- 说明：要让自签 vbmeta 通过，需要同时覆盖/重建这些分区内嵌 vbmeta 或让顶层 vbmeta 的 hash 描述符与打补丁后的镜像一致（用户已确认：自签 vbmeta 里要写 boot hash 描述符）。

## 3. 下一步（待用户确认后执行）

1. **离线准备（不碰设备）**
   - 用 RSA2048 生成自定义密钥与 `avb_custom_key` 公钥 blob（520 B，n0inv/n/rr，`avbtool extract_public_key` 格式）。
   - 决定 root 方案：KernelSU 打补丁 `init_boot`/`boot`（GKI 6.1.145）或 Magisk patched init_boot；产出 patched `boot`/`init_boot`。
   - 用自签密钥重建顶层 `vbmeta`（flags=1，含 boot/init_boot/vendor_boot/dtbo 等 hash 描述符，hash 与 patched 镜像一致）以及各分区内嵌 vbmeta（或改为顶层直接 hash）。**OS6 的 vbmeta 链结构与 OS5 相同**，构造脚本可在现有 `scripts/build_selfsigned_vbmeta.py` 基础上扩展。
2. **拿回临时 root**（99491，上一次 01:41 成功过，但失败率不低）：只读 dump `devinfo`、`uefivarstore`、当前 `abl_b/xbl_b/boot_b/init_boot_b/vbmeta_b` 作为基线并备份。
3. **建立 fastbootd 自恢复保险**：确认 `GpuConfiguration` 记录正常后，注入 `androidboot.flash.locked=0 androidboot.verifiedbootstate=orange`，使 fastbootd 报 `unlocked:yes`（OS4 已验证；OS6 需复核 recsize/记录是否被写坏）。
4. **解锁窗口**：写 devinfo `0x0d/0x0e=1` → 重启 → 预期 ABL `device is unlock, do not allow boot!` 并留在 fastboot、`getvar unlocked=yes`。
5. **刷写**：`fastboot flash avb_custom_key <pkmd>`、`flash vbmeta`、`flash boot`/`init_boot`（按选定 root 方案）、必要时 `vendor_boot`/`dtbo`；核对回执。
6. **回锁**：`vivo_bsp lock_vivo`（清 devinfo 解锁位）→ `getvar unlocked=no` → 重启。
7. **验收**：`ro.boot.verifiedbootstate=yellow`、`flash.locked=1`、重启后 root 仍在、模块/管理器可用。

风险控制：回锁后 fastboot 无写权限，因此第 3 步 fastbootd 保险必须先验证；刷写前保留 `out/recovery/` 全套官方恢复镜像。
