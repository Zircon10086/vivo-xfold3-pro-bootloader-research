# 41 · oem.prop 实验导致启动失败：根因分析、恢复包与教训（2026-12-15 晚）

> 状态：**设备当前不能启动 Android**，停在 ABL fastboot；已从官方 OS4 全量包中解出原始 `oem`/`vbmeta_oem` 镜像并做成恢复包（`out/recovery/`）。恢复需要人工作业（Recovery 卡刷 / 售后线刷 / EDL）或新的可写通道；本会话到此阻断。

## 1. 实验经过（事实）

1. 目标：利用 `oem`/`vgc` 的 fstab `vverify`（解析为 `verify` 位 0x40）与 `vbmeta_oem` 无签名（alg=0），修改 `/oem/oem.prop` 注入 `ro.debuggable=1`、`ro.secure=0`，尝试做持久 root（不是解锁）。
2. 做法（2026-12-15 18:30–18:45）：
   - 读 `oem_a`（super 逻辑分区，extent 起始 sector 19348464 = super 字节偏移 9,906,413,568）前 2,265,088 字节为 `out/oem_dump.bin`（与官方镜像前 0x229000 字节逐字节一致）。
   - 在 `oem_dump.bin` 内把 `/oem/oem.prop`（偏移 2213648，长度 952）中的两行同长度替换为 `ro.debuggable=1`、`ro.secure=0` + 换行填充；按原布局重算 oem 哈希树（image_size 0x21d000，tree 0x21d000/0x6000，salt 不变，top-first），新 root = `807d8033b4b48f060e78e68372f746c0948d9aad51577036d0a1995424ac2a02`。
   - 把新 root 写入 `vbmeta_oem_a` 的哈希树描述符（文件偏移 0xc2f），得到 `out/vbmeta_oem_a_new.img`（65,536 字节）。
   - 把 2,265,088 字节新镜像写到 super 偏移 9,906,413,568（**只覆盖 [0, 0x229000)**），把 vbmeta_oem_a 写到分区 0；均做了回读比对。
3. 修改后重启：120 s 内 adb 未出现；约 20 s 后 `fastboot devices` 看到 ABL fastboot（`is-userspace: no`、`unlocked: no`）。此后每次 `fastboot reboot` 均尝试启动后回到 fastboot；`fastboot reboot fastboot` 可进 fastbootd，但 `unlocked: no`。

## 2. 官方镜像结构（事实，来自从 `update-full.zip` 解出的官方数据）

- 从 `PD2337B_A_14.0.18.7.W10.V000L1-update-full.zip` 的 `oem_zip/oem_PD2337B_CN-ZH_FULL_SC_NULL.zip` 中取出内嵌 `payload.bin`（400,880 B，REPLACE_ZSTD；manifest 仅含 `oem`、`vbmeta_oem` 两分区），解出：
  - **官方 `oem` 镜像 = 2,347,008 B (0x23D000)**，sha256 `e442172105fe01b249412ff8b47c66ba15d94a5d15e0e95e43f88e15fd041301`。
  - 其末尾 64 字节为 **AVB footer**（`AVBf`，version 1，大端）：`original_image_size=0x21d000`、`vbmeta_offset=0x229000`、`vbmeta_size=0x540`。
  - `0x229000..0x229540` 为 **嵌入式 vbmeta**（`AVB0`，alg=1 SHA256_RSA2048，auth=0x140、aux=0x300、descriptors=0xf8，公钥 520 B），其 hashtree 描述符 root = `02f7c4d0008a6b8aea0564fd93d9413f3b4b92dd614be5442e0fda4a8ec88008`（原 oem root），image 0x21d000 / tree 0x21d000+0x6000 / fec 0x223000+0x6000、salt 与设备原描述符完全一致。
  - **官方 `vbmeta_oem` 镜像 = 4,096 B**，sha256 `4016341e37400de6368f4fc4a82f46d74fdd8128d49bc63ba7726e0b441bd432`；alg=0，aux=2944，descriptors=2896（除 oem hashtree 描述符外还有大量 property 描述符，待分析）。
- 设备上原 `vbmeta_oem_a` 前 4 KiB 与官方 4 KiB 一致（原始 64 KiB 备份 sha256 `a772563e…b37080f25f`）。
- 外层 `update-full.zip` 的 metadata（`META-INF/com/android/metadata`）：`ota-type=AB`、`package-type=dota`、`vota-update=recovery`、`zeldadoor=true`、`vpost-install=true`、`wipe-data=true`；`payload_properties.txt` 的 `METADATA_SIZE=15967`。外层主 payload manifest（24,019 B）里 **没有** `oem` 分区操作（只有 system/vendor/... 与 vbmeta 等）；`oem`/`vbmeta_oem` 仅在 `oem_zip` 内嵌 payload 里。

## 3. 失败原因（推断，按证据强度）

**主因（高置信度）**：设备校验 `oem` 时使用 **oem 分区内嵌的签名 vbmeta**（`0x229000` 处，root = `02f7…`）或至少会校验它；而本次写入只改了 [0,0x229000) 的数据/哈希树，新树 root 为 `807d…`，与仍未改动的内嵌 vbmeta root `02f7…` 不匹配 → dm-verity/Avb 校验失败 → 启动失败回到 fastboot。独立的无签名 `vbmeta_oem_a` 不是唯一的校验来源；只改它不足。

辅助证据/其他可能（未能用日志验证，因无 root 读 logfs）：
- 本次修改把原哈希树覆盖为新树、把原 FEC 留在原位；在“旧内嵌 vbmeta root + 新树”下，即使 FEC 能修数据块，也无法修哈希树/根不匹配。
- `dm_verity_fec_vivo` 是否在同一挂载点额外做了别的检查（未知）。
- 对 `oem`/`vgc` 的 `verify`（vverify）具体走哪个 vbmeta/哪段代码，仍未在 `libfs_mgr.so` 中确证；`vverify` 的 root_digest 属性 `partition.oem.verified.root_digest` 来自已挂载 dm 表（AOSP `fs_mgr_get_hashtree_info` 解析 dm 表 tokens[7]/[8]），无法区分 root 来自内嵌 vbmeta 还是独立 `vbmeta_oem`。

**结论**：`oem.prop` 持久 root 路线在“内嵌签名 vbmeta”存在的前提下**基本被阻断**：要改 oem 内容就必须同时改内嵌 vbmeta 的 root，而它带 SHA256_RSA2048 签名（alg=1），无 OEM 私钥无法重签；除非校验器不验该签名（未证实且不能依赖）。

> 更新（2026-12-15 晚补）：本节的“内嵌签名 vbmeta 阻断”推断已由 `docs/42` 的 `libfs_mgr.so`/`libfec.so` 反汇编**静态确证**（vverify→fs_mgr_setup_verity→libfec fec_open→parse_vbmeta_from_footer→内嵌 vbmeta；且校验器**无公钥锚定**，alg=0 返回码 1 被接受 → 可用 alg=0 伪造嵌入式 vbmeta 实现持久 root，见 `out/persistent_root_plan/`）。

## 4. 连带破坏：uefivarstore 的 GpuConfiguration 记录

- 18:40 把 `GpuConfiguration` 记录写为 `recsize = 18 + 34 + 26 + 16 = 94`（数据 26 B，`" msm_kgsl.preempt_enable=1"`），94 非 4 字节对齐；原始记录 recsize=84（4 对齐）。
- 之后在 ABL fastboot 测 `oem set-gpu-preemption`：**所有参数长度（扫描 1..38）都返回 `Set GPU HW Preemption: : failed!`**；而 `oem set-hw-fence-value` 仍 OKAY（新建/更新 HwFenceConfiguration 成功），可见不是 ABL 变量服务整体坏，而是 Gpu 记录本身不被 SetVariable 接受。
- 推断：ABL 的 DataStore SetVariable 对已有记录的大小/对齐有要求；94 的对齐/尺寸不符导致失败（未静态确证 ABL 变量服务代码路径）。
- 影响：**无法再用 `oem set-gpu-preemption` 注入 cmdline**；HwFence 通道又因 HwFence getter 初始 DataSize=0x20（32 字节，而 handler 前缀 ` msm_hw_fence.enable=` 已 21 字节）只能放 ≤11 字节参数，无法承载 `androidboot.verifiedbootstate=orange`（35 字节）；DisplayPanelConfiguration 不在 ABL 的 uefivarstore（getter 读不到），`oem select-display-panel` 写的 `DisplayPanelOverride` 也不被 ABL 读入 cmdline（实测无效果）。
- 于是 **fastbootd 解锁判定**（AOSP `GetDeviceLockStatus()` 读 `/proc/cmdline` 找 `androidboot.verifiedbootstate=orange`）无法再被我们打出 → fastbootd 一直 locked，不能作为回刷通道。
- 追加负向实验（19:44–19:47）：HwFence getter 的静态 DataSize 初值为 0x20（32 字节，实测 PE .data 0xd5200），` oem set-hw-fence-value 1 androidboot.verifiedbootstate=orange` 写入 58 字节值；先 `fastboot reboot` 让 ABL 正常启动尝试失败回到 fastboot（同一次 ABL 运行内 UpdateCmdLine 应已首读失败并把 DataSize 回写为 58），随即 `fastboot reboot fastboot` —— fastbootd 仍 `unlocked: no`。说明该路径下 UpdateCmdLine 未在同一 ABL 运行内二次调用（或 GetVariable 未回写 DataSize/重启重置了 ABL 内存），HwFence 通道不可用。
- 恢复 Android/root 后必须把 GpuConfiguration recsize 改回 4 对齐（或用 `device_dump/stage-20261215-4/uefivarstore.bin` 整库回写），否则该注入通道不可用。

## 5. 恢复通道评估（均未在本次成功执行）

| 通道 | 现状 | 可行性/备注 |
|---|---|---|
| vivo Recovery 卡刷 | 设备可进 Recovery 的前提是用户按键（Fastboot 菜单 → Recovery Mode）；当前在 ABL fastboot，可用 `fastboot reboot recovery`/`oem reboot-recovery`（未测，可能把设备留在需要按键的 Recovery UI） | 官方支持页面：无法开机时按住 **音量上 + 电源** 进 Fastboot Mode，音量下选 Recovery Mode 后电源确认；Recovery 可“安装升级软件”（本地 ZIP，位于内部存储根目录，或部分机型支持 OTG 存储/在线升级）。要安装的包需在 `/sdcard` 或 OTG 上；设备无法启动，放文件需要 Recovery 自身能读 OTG 或联网。OS4/OS5 `update-full.zip` 在本项目 `rom/`；官方 OTA metadata 标 `vota-update=recovery`，且 `oem_zip` 携带 `oem`+`vbmeta_oem` 两分区 payload（**推测** Recovery/OTA 更新会一并写这两个分区，未验证）。 |
| vivo 售后/线刷工具 | 未执行 | 官方服务中心用工厂包（QFIL/9008 或产线工具）重刷，可确定恢复。若走售后，需说明分区被改、要整机重刷，不需要解释研究。 |
| EDL 9008 + vivo 签名 firehose | 未执行；本机无边 firehose | `oem reboot-edl` 锁态需内置公钥 "chocolate" 验签（静态已确认拒绝）；硬件按键/测试点进入 EDL 的途径未验证；XDA 有 X Fold3 Pro 可能需测试点进 EDL 的讨论。即使进 EDL，也需 vivo SM8650 签名 firehose（未取得）。 |
| fastbootd / ABL fastboot 直接写 | 不可行 | ABL fastboot 锁态拒绝 flash/erase/set_active；fastbootd 因 cmdline 无法再伪造 orange 而 locked。 |

## 6. 恢复包（已落盘）

`out/recovery/`：

- `oem_official_OS4.img`（2,347,008 B，sha256 `e4421721…fd041301`）
- `vbmeta_oem_a_device_original_64k.img`（65,536 B，sha256 `a772563e…b37080f25f`）
- `vbmeta_oem_a_official_OS4_4k.img`（4,096 B，sha256 `4016341e…441bd432`）
- `oem_zip_payload_OS4.bin`（400,880 B）、`oem_prop_official_OS4.prop`（952 B）
- `README.md`：状态、根因、恢复命令与注意事项。

设备当前状态：ABL fastboot、slot a、`unlocked: no`。已清理 `DisplayPanelOverride`（无参 `oem select-display-panel` 返回 OKAY）。**不要再 `fab`-刷或清数据**；等待人工恢复。

## 7. 教训

1. 对任何分区做哈希树改写前，先看**分区尾部/AVB footer**：`oem`/`vgc` 镜像末尾带 footer，footer 指向分区内**embedded signed vbmeta**（alg=1）；独立 `vbmeta_oem`（alg=0）不是全部真相。仅改独立 vbmeta 是无效的。
2. 改 uefivarstore 记录时 `recsize` 必须保持原对齐/尺寸约定（本次 +16 slack 变 94 破坏 4 对齐），否则 ABL 的 SetVariable 会对该变量永久失败；重建数据应优先从原始 dump 的 manifest 复制原 recsize 规则，或直接保持 `recsize = align(4, 原 recsize)`。
3. fastbootd 的“解锁”不是 bootloader 状态，而是 `GetDeviceLockStatus()` 读 `/proc/cmdline` 找字面 `androidboot.verifiedbootstate=orange`（AOSP utility.cpp，已在源码中核实）；因此能伪造 cmdline 时它是回刷通道，不能伪造时立刻失效——不要把设备恢复能力押在它上面。
4. 关键恢复镜像可以从官方 `update-full.zip` 的 `oem_zip` 内嵌 payload 离线还原（本机已完成），不必等售后数据；但写入通道才是瓶颈。
5. 一次实验前应先保留**完整分区（含尾部 embedded vbmeta/footer）**的 dump，本次只 dump 了前 0x229000 字节（所幸官方镜像可补全）。
