# 40 · 2026-12-15 晚间进展：cmdline 注入能力扩展、fastbootd 锁态伪造与剩余阻断

> 面：vivo X Fold3 Pro（PD2337B，SM8650，OS4 `PD2337_A_14.0.18.7.W10.V000L1`，内核 `6.1.57-android14-11-maybe-dirty`，slot `_a`，devinfo 锁定，secure 全 0）
> 时间：2026-12-15 17:50–19:20（Asia/Shanghai）
> 结论先行：本轮没有完成「BL 解锁/持久解锁」。得到并实测了两项新的真实能力（1. 任意内核 cmdline 片段注入已知并可完整利用；2. 借助 `androidboot.flash.locked=0` 伪造使 **userspace fastbootd** 认为设备已解锁并允许刷写物理分区），同时用实验排除了若干看似可行的路线（dm-verity logging 被 vivo FEC 兜底、system 分区篡改被 FEC 恢复、fastbootd 无 flashing 命令）。剩余阻断为 RSA-2048 解锁票据 / TZ∩hyp 的 PIL 镜像认证 / FEC 保护的 signed vbmeta 链，属于当前证据下的不可绕过问题。

## 1. 本轮新确认的能力

### 1.1 ABL 启动 cmdline 片段注入（已有能力，本轮补齐“可控属性”边界）

- `uefivarstore` 是 ABL/DataStore 侧变量库；ABL 在构造 Linux cmdline 时直接读取 vendor GUID `882f8c2b-9646-435f-8de5-f208ff80c1bd` 下的：
  - `GpuConfiguration` → 片段前缀 ` msm_kgsl.preempt_enable=`，先查变量后拼入 cmdline；变量内容被原样当作字符串片段使用（含空格可注入额外 token）。
  - `HwFenceConfiguration`（`oem set-hw-fence-value`，前缀 ` msm_hw_fence.enable=`）与 `DisplayPanelConfiguration`、`DisplayPanelOverride` 同类。
- 直接编辑 `uefivarstore` 中 `GpuConfiguration`（p2 的 b0/b1 两个 bank，改 recsize + 数据）可绕过 fastboot 命令约 63 字节的截断，实测 131 字节片段在 `/proc/cmdline` 完整出现。可复用脚本：`scripts/set_gpu_cmdline.py "<片段>"`（通过 99491 stage 读/改/写 uefivarstore 并重启）。
- fastboot 命令 `oem set-gpu-preemption` / `oem set-hw-fence-value` 允许在锁态执行并持久化这些变量；无参调用会写空前缀导致 `msm_kgsl.preempt_enable=` 崩溃循环（docs/34）。

### 1.2 伪造 `androidboot.flash.locked=0` → fastbootd 解锁判定被绕过（本轮新发现）

实测（2026-12-15）：

1. 把 `GpuConfiguration` 写为：
   `" msm_kgsl.preempt_enable=1 androidboot.flash.locked=0 androidboot.verifiedbootstate=orange androidboot.vbmeta.device_state=unlocked"`
   重启后 `getprop`：`ro.boot.flash.locked=0`、`ro.boot.verifiedbootstate=orange`、`ro.boot.vbmeta.device_state=unlocked`。
2. `adb reboot fastboot`（或从 ABL fastboot 用 `fastboot reboot fastboot`）进入 **userspace fastbootd**（`is-userspace: yes`）。
3. 此时 fastbootd 报 `unlocked: yes`；`fastboot flash misc misc-clearonce.img` → `OKAY`，**物理分区可刷**。
4. 对照实验（不带 `androidboot.flash.locked=0` 伪造，`ro.boot.flash.locked=1`）：
   - fastbootd `unlocked: no`
   - `fastboot flash misc ...` → `FAILED (remote: 'Download is not allowed on locked devices')`
   - `fastboot flashing get_unlock_ability` → `FAILED (remote: 'Unrecognized command flashing get_unlock_ability')`（fastbootd 不提供 flashing 命令）。
5. 回退通道：从 **ABL fastboot** 执行 `fastboot reboot fastboot` 能进入 fastbootd（本次实测；当时 cmdline 带有 `flash.locked=0` 伪造，因此 fastbootd 仍 `unlocked: yes`）。即只要 ABL 还能进 fastboot，就可用 fastbootd 回刷物理分区。**这推翻了 docs/23 §7 第 4 条“锁态 fastboot 不可写、不能当救命绳”的旧判断**；但 `abl*/xbl*/tz/keymaster/uefisecapp` 仍不可轻写（写坏 ABL 会连 fastboot 都没有）。

> 说明：fastbootd 报的 `unlocked: yes` 是 **用户态误信 cmdline 属性**，不是 bootloader 真实解锁；ABL fastboot 里的 `getvar unlocked` 仍为 `no`（devinfo 未变）。但这让“锁态下刷写物理/逻辑分区”成为现实，改变了所有只读/可回退实验的风险边界。

**恢复路径更新**：Android 若起不来，只要 ABL 正常：硬件键/BCB 进 ABL fastboot → `fastboot reboot fastboot` → fastbootd（若 `flash.locked=0` 伪造仍在 uefivarstore 中会保持 `unlocked: yes`）→ 用 fastbootd 刷回备份分区。该路径在“Android 正常”和“从 ABL fastboot 进入 fastbootd”两种场景下已实测；未实测“Android 完全无法启动时的硬件键进 fastboot”（需要人工按键，本轮未做）。

### 1.3 `androidboot.veritymode=logging` 注入被 init 采用，但被 vivo FEC 抵消

- 注入 `androidboot.veritymode=logging` 后 `/proc/cmdline` 含该 token，`getprop ro.boot.veritymode=logging`。
- 本次抓到的内核日志直接证明属性注入生效：
  `init: Init cannot set 'ro.boot.veritymode' to 'eio': Read-only property was already set`
  —— init 先采纳了 cmdline 的 logging，之后 bootconfig 的 eio 设置失败。
- 但 vivo 内核加载了自定义模块 `dm_verity_fec_vivo`。实测（在未压缩 Layout-0 的 `/system/etc/theme/style/1/icons/*.png` 上篡改底层 super 数据块并经 `/dev/block/dm-9` 读取）：
  - 单字节改：`device-mapper: verity-fec: 254:2: FEC 11612160: corrected 1 errors`
  - 256 字节改：`corrected 254 errors`
  - 4096 字节整块改：`corrected 2394 errors`
  - 整文件 118,784 字节（29 块）全改：`corrected 4084 errors`（每块），读回仍是原始 PNG（头 `89 50 4E 47 0D 0A 1A 0A`）。
  - 结论：篡改底层数据块后 dm-verity 会进入 FEC 纠正并**恢复原始内容**，即使处于 logging 模式也不会把被改内容交给上层。要利用“改 system 分区”必须同时攻破 FEC 校验数据，本轮未取得其布局/密钥/格式。
- 另：`/dev/block/dm-2`（system_a dm-linear）只读（`ro=1`，写返回 EPERM）；底层 `/dev/block/sda27`（super）可直接写但需 `sync` 才落到设备，且被 FEC 还原；实验写入的字节均已恢复为原值。

## 2. 本轮静态分析新增（与解锁路线的关系）

1. **ABL 静态 key 表**（docs/37、39 补强）：
   - 0xd9560 起是 0x38 步长的记录表：key blob 有 `chocolate`(0xd8b38)/`donuts`(0xd8d40)/`hedgehog`(0xd8f48)/`lollipop`(0xd9150)/`kangaroo`(0xd9358)，每个 0x208 字节；记录名映射如 `unlock`/`unlock2` → `hedgehog`、`vivoroot` → `donuts`、`engineermode` → `kangaroo`。
   - `unlock`/`unlock2` 的验证材料在 **ABL 镜像内静态表**，不在可写分区/变量里（docs/39）；`frp`/`secure` 走记录协议（提供者在 uefi_unpack 之外，疑在 XBL/未解包 FV）。
2. **vivoroot 验证**（新）：`0x8351c` 从 "secure" 或 "persist" 记录读 0x400 字节，把其中的 0x3fc 字节交给 `0x831a4("vivoroot", ...)` 做 RSA 验签（公钥记录 `vivoroot`→`donuts`），成功后输出 4 字节 flags；flags bit0 被 `0x79a74`、`0x8a198`、`0x865cc` 等使用（AVB 哈希不匹配分支也在 `0x8a198` 检查 bit0），bit1 在 `0x7a43c` 使用。即存在一条 vivo 官方的 “vivoroot” 授权路径，但需要 `donuts` 私钥签名的 token；设备 secure 全 0、persist 中也未发现可用 token，网上 `vivoroot工具` 仅见百度网盘线索（1MB，老机型，未下载验证）。
3. **PILDxe（`pe_root_18ccf8_gz0_8_289590_18.efi`）对 ABL 做 AuthAndReset**：
   - 该模块解析 `gz_root_18ccf8_0.bin` 的 `[ABL]`（`Type=elf_fv`、`PartiGuid=abl_a type GUID`、`Unlock = Yes`）与 `[ImageFv]`（也 `Unlock=Yes`）条目；日志格式 `pil-%s Done t=%dms s=%dms a=%dms f=%dms d=%dms`。
   - 加载流程调用的回调包含 `AuthAndReset`（以及 LoadMetaData/ValidateMetaData/SetupMemoryRange/LoadSegments/PostLoad 等）；实现不在 uefi_unpack 中。
   - 在 `hyp_a.img` 找到 `qhee_hyp_client_pil_auth_continue`，在 `tz_a.img` 找到 `Failed to authenticate`。**推断（高置信）**：ABL 镜像认证由 TZ/hyp 完成，受 fuse 控制，不随 devinfo 解锁状态放宽；`Unlock=Yes` 的准确语义仍未解（但在设备锁态下 ABL 被认证加载是事实）。
   - 因此 **patched abl_a 仍是单向门**：认证失败则 ABL 不运行、无 fastboot/Android → 无可用恢复；本轮不做。

## 3. 已被本轮实验/分析进一步排除的路线

| 路线 | 结论 | 证据 |
|---|---|---|
| 用 `androidboot.veritymode=disabled/logging` 关闭或削弱 dm-verity | 不成立（内容会被 FEC 还原；logging 仅错误处理策略） | §1.3 实测 FEC 纠正数据块 |
| 直接写 system 分区/底层 super 改文件（如 build.prop） | 不成立（dm 只读/FEC 还原） | §1.3；`dm-2 ro=1` |
| 用 fastbootd 锁态伪造直接解锁 | 不成立（fastbootd 无 flashing 命令，且 `unlocked` 只是用户态属性） | §1.2 对照；`flashing get_unlock_ability` 返回 Unrecognized command |
| 改 uefivarstore 标准变量让 BDS 走 BootNext | 不成立（BDS 标准变量走 TEE 变量表；BDS 默认应用路径先加载 LinuxLoader） | docs/35、36、39 |
| 改 unlock/unlock2 记录或公钥 | 不成立（key 静态在 ABL 镜像内；记录后端不在 uefivarstore） | docs/37、39 |
| 用 vivoroot token 放宽 AVB | 未拿到 token；需 donuts 私钥签名 | §2.2 |
| 写 patched abl_a | 当前不可行（PIL 认证经 TZ/hyp，且认证失败无恢复通道） | §2.3；docs/20 §6 |

## 4. 尚存可继续的方向（下一会话）

1. **vivoroot / 官方工具**：继续找 `vivoroot工具`（百度网盘线索）或 vivo 内部工具/线下服务是否签发 “vivoroot” token；若拿到 token，可按 §2.2 路径测试（token 存入 secure/persist 记录或分区前 0x400 字节——具体存储位置需先确认 `0x83628` 的记录来源）。
2. **`oem`/`vgc` 的 `vverify` 含义**：`vverify` 是 fstab 里 `verify` 标志的别名（init 0x1afdac 处解析 → 置 flags bit 0x40，同 `verify`）；若 `verify` 在该 vivo init 中实际加载 `vbmeta_oem`/`vbmeta_vgc`（二者 alg=0 无签名），则 `/oem` 或 `/vendor/vgc` 的内容可能可改。可先静态确认 `verify` 分支的代码路径，再决定是否测试；`/vendor/vgc` 的 `load_vgc_extra_props` 系统属性加载机制值得关注（若可注入任意 prop 或任意 init rc，则可能是持久 root 路线，但当前未证实）。
3. **dm_verity_fec_vivo 逆向**：从 `vendor_dlkm` 取 `dm_verity_fec_vivo.ko`（或内核内建镜像）分析其 FC/冗余格式；若能构造“数据+FEC 同时改”的镜像，则 system 篡改路线重启。
4. **PIL AuthAndReset 语义**：在 hyp/TZ 中继续确认 `Unlock=Yes` 是否在任何条件下跳过 ABL 认证；若存在“devinfo 解锁 → 跳过 ABL 认证”的分支，则 `devinfo=1 + patched abl_a` 可成为真正解锁（当前无证据，且失败不可恢复，需先有安全验证方法或备用恢复手段）。
5. **QSEECom 直连 TA**：本轮测试 `libQSEEComAPI.so` 的 `QSEECom_start_app` 因 `TZCom_getRootEnvObject ret=1` 失败（"clientEnv" 拿不到）；若能从其他路径（如内核 QSEECom ioctl、M4 服务）访问 `qcom.tz.uefisecapp` 的变量服务（0x8000/0x8001），则可就地读/写 TEE 变量表（BootNext、DefaultBDSBootApp 等）——但需先解决 TA 加载/访问控制。

## 5. 本轮设备写入与回退记录

- 写入：`uefivarstore`（仅 GpuConfiguration，经 varstore pack 后由 uid0 stage W 写 p2 b0/b1；每次写入后回读比对）；
- 底层 super（sda27）写入仅用于 dm-verity/FEC 实验的“无害 PNG 数据块”字节，已全部写回原值（依原字节备份）；
- 设备重启若干次；最终恢复到基线 `GpuConfiguration=" msm_kgsl.preempt_enable=1"` 后重启验证；
- 未写 `abl*` / `xbl*` / `tz` / `keymaster` / `uefisecapp` / `secure` / `devinfo` / `boot` / `vbmeta`。

## 6. 最终状态（收尾验证，见对话）

- Android 正常启动（`sys.boot_completed=1`，kernel 6.1.57，kgsl 正常）
- `ro.boot.flash.locked=1`、`ro.boot.veritymode=eio`、SELinux Enforcing
- `cat /proc/cmdline` 仅含 `msm_kgsl.preempt_enable=1`（无测试注入 token）
- 设备 /data/local/tmp 临时文件清理
