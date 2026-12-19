# 50 · OS6 custom-key 路线：离线产物与基线（2026-12-17 03:4x）

> 本文件记录第 1 步（离线构造）完成与第 2 步（基线 dump）的实际情况；未改设备分区、未重启到 fastboot。

## 1. 第 1 步：离线构造（完成）

脚本 `scripts/build_custom_key_route_os6.py`，输入为 OS6 原始镜像（`out/images/os6/`）与 SukiSU Nova 修补镜像（`out/sukisu_patched_os6/`），输出在 `out/custom_key_route_os6/`：

| 文件 | 大小 | sha256 | 说明 |
|---|---|---|---|
| `custom_key_rsa2048.pem` | 1704 | `c13cb5d8…9ebdb` | 自生成 RSA2048 私钥（PKCS#8，无密码） |
| `avb_custom_key.bin` | 520 | `0cf87628…a50bdfc` | AVB 公钥 blob（bits=2048、n0inv、n、rr），即 `fastboot flash avb_custom_key` 的载荷 |
| `boot_patched_resigned.img` | 100663296 | `3d521f8e…b7e885` | SukiSU 修补 boot；内嵌 vbmeta 重签：hash 描述符更新为 orig=38436864、salt+data 摘要 `9f7d8b71…`、公钥换成本次自签公钥 |
| `init_boot_patched_resigned.img` | 8388608 | `29412504…e26ac65` | 同上：orig=3055616、摘要 `c794a6c3…` |
| `boot_patched_resigned_vbmeta.bin` / `init_boot_patched_resigned_vbmeta.bin` | 1792 / 1664 | `0af87369…` / `7b3ac837…` | 内嵌 vbmeta 单独抽出，供设备端验证 |
| `vbmeta_new.img` | 8192 | `7a4e95f9…a86ff51` | 顶层 vbmeta：flags=1（HASHTREE_DISABLED），**boot / init_boot 的 chain 描述符替换为直接 hash 描述符**（引用重签后的 patched 镜像，hash 已按 salt+镜像重算），其余 5 个 chain（dtbo/pvmfw/recovery/vbmeta_system/vendor_boot）原样保留 OEM 公钥；顶层公钥与签名换成自签密钥；尾部补零到 8192 字节整分区 |

结构校验（PC 侧 Python + 设备端真实 libavb）：

- 顶层 vbmeta：hash(header+aux) == auth 里的 digest，RSA 签名校验通过，pk blob 与 `avb_custom_key.bin` 逐字节一致，descriptor 总长 3528 ≤ pk_off 4360，flags=1。
- 顶层 descriptor 遍历：hash `boot`(img_size 38436864)、chain dtbo、hash `init_boot`(3055616)、chain pvmfw/recovery/vbmeta_system/vendor_boot，遍历终点 0xdc8 == descriptors_size。
- 设备端 `out/verify_vbmeta`（dlopen `/system/lib64/libfec.so` 调 `avb_vbmeta_image_verify`）：`vbmeta_new.img verify=0`，`boot_patched_resigned_vbmeta.bin verify=0`，`init_boot_patched_resigned_vbmeta.bin verify=0`（libavb 自洽校验全过）。

遗留说明：
- patched 镜像的 AVB footer 由 SukiSU 保留在 `orig_size` 处，内嵌 vbmeta 原先的 salt/digest 是 OEM 旧值；重签后已更新。顶层改用 hash 描述符后，boot/init_boot 的内嵌 vbmeta 不再走 chain 校验，但保留重签版本无副作用。
- `out_alg=520` 是 `verify_vbmeta` 的输出参数未初始化/回调语义，与 520 B 公钥无关，忽略。

## 2. 第 2 步：基线 dump（使用 12-16 19:11 已有 dump，已核对；新一次 `exp99491-readonly --dump-only` 未成功）

设备端 `/data/local/tmp/vivo_dump/`（12-16 19:11，root 进程内只读 dump）已拉到本地 `device_dump/os6-baseline-20261217/`：

- `vbmeta_b.img` 65536 B：前 8192 B sha256 `cd5148ff…` 与 OS6 更新包 `vbmeta.img` 完全一致，其余 8192–65536 全 0。此前记录的 `3b3bbe33…` 差异只是「8192 文件 vs 64K 分区+补零」的哈希差异，不是内容差异。
- `boot_b` sha `75b1c789…`、`init_boot_b` sha `ad039329…` 与 OS6 包内原始镜像一致；`vbmeta_a` 前 8192 同样与 OS6 一致。
- `abl_b` / `xbl_b` / `tz_b` / `hyp_b` / `aop_b` / `keymaster_b` / `uefi_b` 前缀与 OS6 包镜像逐字节一致（dump 是整分区，前段即镜像）。
- `devinfo.img` 4096 B：magic `ANDROID-BOOT!`，`0x0d=0x0e=0x00`（未解锁），`0x0f=0x01`，其余仅 0x90=0x90、0xca0=0xca0，无 custom key 区数据。
- `uefivarstore.img` 524288 B：GpuConfiguration（两 bank）recsize=84、值 26 B ` msm_kgsl.preempt_enable=1`（正常基线）；HwFenceConfiguration 仍是 124 B / 59 B `" msm_hw_fence.enable=1 androidboot.verifiedbootstate=orange"` 的旧残留（无害，但回锁前应清掉，避免 fastbootd 误判 unlocked）。
- `misc.img`、`qmcs.img` 已在本地同一目录。

新 dump 尝试（供记录）：
- 03:39 `./exp99491-readonly --profile ./cve99491.profile --dump-only`（Enforcing，未 `--prep`）：cand1/8 读状态失败 errno=11，随后 go 管道写入 EPIPE（errno=32）→ `no live cred among 8 candidates`。
- 03:42 重跑：cand1/8 try1 euid=2000 后进程卡在 `pipe_write`（/proc/pid/stack：__wake_up→pipe_write→vfs_write），SIGKILL 无效；03:47 设备自行重启（crash buffer 里 init 多次 SIGABRT），重启后 green/locked/Enforcing、slot b、boot_completed=1。未产生 `vivo_dump-20261214-1`。
- 结论：99491 的 cred oracle 目前不稳定（偶发通过、偶发卡 pipe_write→重启），**不再用它重取 basine**；已有 12-16 19:11 的 dump 与 OS6 镜像逐字节吻合，足够作为基线。

## 3. 下一步（待用户确认后执行）

1. 清理 `uefivarstore` 的 HwFenceConfiguration 旧 orange 残留（用临时 root 写，或先不动，等 fastbootd 步骤一起处理）。
2. fastbootd 自恢复保险：`uefivarstore` GpuConfiguration 注入 `androidboot.flash.locked=0 androidboot.verifiedbootstate=orange`（OS4 已验证；OS6 需复核），确认 fastbootd 报 `unlocked: yes` 才继续。
3. 解锁窗口：写 `devinfo 0x0d/0x0e=1` → 重启到 ABL fastboot → `flash avb_custom_key out/custom_key_route_os6/avb_custom_key.bin`、`flash vbmeta out/custom_key_route_os6/vbmeta_new.img`、`flash boot boot_patched_resigned.img`、`flash init_boot init_boot_patched_resigned.img` → `vivo_bsp lock_vivo` → 重启。
4. 验收：`ro.boot.verifiedbootstate=yellow`、`flash.locked=1`、boot 后 root/KSU 可用、重启保持。
