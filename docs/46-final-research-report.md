# 46 · 最终研究报告：vivo X Fold3 Pro Bootloader 解锁鉴权研究（项目收尾汇总）

> **历史报告（旧目标，2026-12-16）**：2026-12-17 起项目最终目标已改为**跨正常重启保持的稳定 root**，当前通过 Yellow 路线实现；orange 解锁路线判定为当前不可行。本文的“最终目标/验收标准”是旧目标记录，仅作历史证据；现行目标见 `docs/00-charter.md`、`docs/52-post-service-strict-route.md`、`docs/53-goal-change-20261217.md`。
> 项目：`xfold3-pro-bootloader-vuln-research`（已停止开发）
> 目标设备：vivo X Fold3 Pro（PD2337B / V2337A，SM8650 pineapple），OS4 `PD2337_A_14.0.18.7.W10.V000L1`，内核 `6.1.57-android14-11-maybe-dirty`
> 性质：自有设备上的授权安全研究
> 收尾日期：2026-12-16
> 本文汇总结论，证据细节见文中引用的各编号文档。

## 1. 一句话结论

**最终目标（绕过 Bootloader 解锁鉴权，并使解锁状态跨正常重启保持）没有达成。** 全程没有找到能把设备带入真实解锁态的路线；所有可写入口都只影响 Android 用户态或内核层，ABL 启动决策仍然要求 vivo 私钥签名的解锁票据。保留下来的现实能力是 **CVE-2026-99491 临时 root（内核层 uid0，重启丢失）** 与 **锁态下用户态 fastbootd 可伪造解锁、可刷物理分区**（仅恢复用途，不是解锁）。设备已恢复为绿色锁定状态正常启动。

## 2. 最终目标与验收标准

- **验收标准**（[docs/00](00-charter.md)、[docs/23](23-progress-and-todo.md)）：① 绕过 Bootloader 解锁鉴权；② 解锁状态在正常重启后保持。
- **明确不算完成**：临时 root、持久化 root（`ro.debuggable=1`）、单独让某个 EFI 执行、fastbootd 显示 `unlocked: yes`、cmdline 注入 `androidboot.flash.locked=0`。
- 最终结论：0 条路线满足两条标准。

## 3. 设备基线（事实）

| 项 | 值 |
|---|---|
| 机型 | vivo X Fold3 Pro PD2337B / V2337A，SM8650（pineapple） |
| 系统 | OriginOS 4 `PD2337_A_14.0.18.7.W10.V000L1`（出厂 OS4，曾用 OS4 全量包降级一次） |
| 内核 | `6.1.57-android14-11-maybe-dirty` |
| 启动链 | 只有 OS4、OS5 两套，双槽 ABL 均为 6.1；slot A = OS4 ABL，slot B = OS5 ABL |
| 锁态 | `verifiedbootstate=green`、`ro.boot.flash.locked=1`、`flash.fbk=1`、`veritymode=enforcing`、SELinux Enforcing |
| 解锁票据 | `secure` 分区 10,485,760 B 逐字节全 0 |
| 回退 | GPT 72 个分区，**没有 `efisp`**、没有 `avb_custom_key` |
| 当前槽位 | `_b`（修复后），Android 正常启动 |

## 4. 研究过程中获得的能力（均实测）

| 能力 | 说明 | 边界 |
|---|---|---|
| CVE-2026-99491 临时 root | wacom HID UAF，稳定拿到内核层 uid0，可读写块设备 | 重启即失；`sh -c` exec 后 euid 掉回 2000/caps 0（[docs/05](05-exploit-99491.md)、[docs/32](32-stage-daemon-and-frp-evidence.md)） |
| `exp99491-stage` 守护进程 | 99491 进程内保留 uid0，提供命令通道 | 只在当前开机周期有效 |
| `uefivarstore` 直接编辑 | uid0 写 `GpuConfiguration` 等 ABL DataStore 变量，ABL 原样拼入内核 cmdline；实测 131 字节片段完整出现 | 只影响 ABL 侧变量，不改 UEFI 标准变量库（[docs/40](40-day2-capabilities-and-blockers.md)） |
| fastboot `oem set-gpu-preemption` | 锁态可执行，写 `GpuConfiguration` | 无参调用会写空前缀导致崩溃循环（[docs/34](34-gpu-preemption-crashloop-fix.md)） |
| 伪造 `androidboot.flash.locked=0` | cmdline 注入后 userspace fastbootd 报 `unlocked: yes`，可 `flash` 物理分区（misc 实测 OKAY） | 用户态误信 cmdline；ABL fastboot 仍 `unlocked: no`；fastbootd 无 `flashing` 命令（[docs/40](40-day2-capabilities-and-blockers.md)） |
| fastbootd 自恢复通道 | ABL fastboot → `fastboot reboot fastboot` → fastbootd，可回刷 oem 等物理分区 | 只要 ABL 完好即可用；`abl/xbl/tz/keymaster/uefisecapp` 仍禁写（[docs/41](41-oem-experiment-failure-and-recovery-kit.md)、[docs/45](45-alg0-embedded-vbmeta-attempt-failed.md)） |

## 5. 路线总表

| # | 路线 | 结果 | 关键依据 |
|---|---|---|---|
| 1 | 只改 devinfo `0x0d/0x0e` 两字节解锁 | **证伪** | 6.1 ABL `check_device_unlock_auth` 失败且解锁态 → `device is unlock, do not allow boot!` 回退 fastboot（[docs/08](08-bootloader-detection.md)、[docs/17](17-full-session-record.md)） |
| 2 | efisp / GBL（NekoYuzu、gbl_root_canoe） | **证伪（无落点）** | GPT 72 项无 `efisp` 分区；ABL 无 efisp/GBL 加载字符串（[docs/09](09-efisp-exploit-analysis.md)、[docs/11](11-efisp-porting-blocker.md)） |
| 3 | 变量库 `BootNext/BootOrder/Boot####` | **证伪（两次）** | 第一次设备路径节点 Type=0x03 写错（应为 0x04），结果不完整；修正复测仍未命中，变量没被消费（[docs/14](14-bootnext-test-result.md)、[docs/33](33-p03-p04-retest-results.md)） |
| 4 | `qmcs` 上放 `BOOTAA64.EFI` 让 BDS 枚举执行 | **未命中** | 无枚举日志、`BootTestRan` 副作用不存在；BDS 正常启动先走 `DefaultBDSBootApp`→LinuxLoader，枚举代码很可能未执行（[docs/22](22-qmcs-boot-efi.md)、[docs/33](33-p03-p04-retest-results.md)、[docs/36](36-qcombds-bootflow-analysis.md)） |
| 5 | 改 uefivarstore 标准变量让 BDS 走 BootNext | **证伪（后端错位）** | UEFI 变量服务经 TA `qcom.tz.uefisecapp` 走 QSEE storage；uefivarstore 是 ABL/XBL DataStore，两条链不相交（[docs/35](35-variabledxe-backend-analysis.md)、[docs/36](36-qcombds-bootflow-analysis.md)） |
| 6 | oem/vgc 分区内嵌 vbmeta 改成 alg=0 无签名 | **判死** | 三种构造（主镜像/TestA 改布局/TestB 原布局）全部启动失败；libfec 解析层接受但 bootloader/UEFI 拒绝（[docs/45](45-alg0-embedded-vbmeta-attempt-failed.md)） |
| 7 | oem 分区内嵌 vbmeta 自签名 alg=1 | **判死** | 设备端 `avb_vbmeta_image_verify=0`、`fec_open=0`，真机仍回 ABL fastboot → bootloader 锚定 OEM 公钥（[docs/42](42-vverify-libfec-avb-trust-anchor.md)、[docs/45](45-alg0-embedded-vbmeta-attempt-failed.md)） |
| 8 | 持久 root：改 oem.prop 注入 `ro.debuggable=1` | **试验失败** | 改了数据重算哈希树但未改内嵌 vbmeta（root 02f7… vs 807d…），校验失败回 fastboot；恢复包已备（[docs/41](41-oem-experiment-failure-and-recovery-kit.md)） |
| 9 | 改 system / 关闭 dm-verity（`veritymode=logging`） | **证伪** | init 采纳 logging，但 `dm_verity_fec_vivo` 把篡改块 FEC 还原为原始 PNG（[docs/40](40-day2-capabilities-and-blockers.md)） |
| 10 | patched `abl_a` | **不可行（单向门）** | 三个启动链镜像均带 vivo 证书链；ABL 经 UEFI PILDxe→TZ/hyp 认证；`[ABL]` 只有 `abl_a` 一条，fastboot 在 ABL 内，写坏无兜底（[docs/20](20-offline-verdict.md)、[docs/40](40-day2-capabilities-and-blockers.md)） |
| 11 | RSA 解锁票据伪造（secure + hedgehog） | **不可行** | secure 全 0；RSA-2048 静态公钥 `hedgehog` 在 ABL 镜像内；无 vivo 私钥（[docs/08](08-bootloader-detection.md)、[docs/37](37-abl-fastboot-handler-eval.md)、[docs/39](39-record-store-analysis.md)） |
| 12 | `vivo_bsp unlock_vivo` → `0x831a4` 前缀拷贝越界 | **未证实，低概率** | `len>0x200` 无上界但受栈 canary 保护；需 download 数据长度可控；单次代码执行≠持久解锁（[docs/43](43-unlock-vivo-input-surface.md)、[docs/44](44-pause-report-routes-and-kernelsu-temp-root.md)） |
| 13 | CVE-2026-24085/24087/24088/24089/24090/24091/24092 静态比对 | **均不构成解锁** | 部分有 OS4 静态匹配；24090 下游 fail-closed；24087 对应 cmdline 注入；24085/24091 面板参数无持久写入（[docs/28](28-cve-2026-24090-os4-abl-match.md)、[docs/29](29-cve-2026-24087-24088-24091-24092-os4-match.md)、[docs/37](37-abl-fastboot-handler-eval.md)、[docs/38](38-abl-remaining-handlers.md)） |
| 14 | Lenovo Qualcomm RPMB PoC | **不适用** | 本机 Keymaster 0x202/0x203 是 VerifiedBootDxe 写 device-state 用的，且本机 RWDeviceState 固定走 devinfo（[docs/30](30-lenovo-qcom-rpmb-poc-os4-assessment.md)、[docs/35](35-variabledxe-backend-analysis.md)） |
| 15 | TZ / QSEECom / `uefisecapp` TA | **无进展** | `TZCom_getRootEnvObject ret=1`；TA 无镜像签名，访问控制未突破（[docs/40](40-day2-capabilities-and-blockers.md)） |
| 16 | 解锁后 KernelSU LKM late-load | **未验证，现实方向** | 99491 只能进程内 euid0/caps（CapBnd=0xe）；`CONFIG_MODULE_SIG_FORCE` 未设；需解决 root 态 exec 后掉权限（[docs/44](44-pause-report-routes-and-kernelsu-temp-root.md)） |

## 6. 关键事实与机制（汇总）

### 6.1 解锁鉴权（ABL）

- `check_device_unlock_auth`（0x781c4）是启动期一致性检查：读 `secure` 分区（0x83e34）与 `seed_token`，交 `0x831a4("unlock2", …)` 用 ABL 内静态公钥 `hedgehog`（2048-bit，0xd8f48）验 RSA 签名。**锁定态验签失败→忽略并继续**；**解锁态验签失败→`verify fail! rebooting…` 拒绝启动**；解锁态本次已解锁=devinfo[0x0d] 或 0xeb8f8。
- `vivo_bsp unlock_vivo`（0xa8fc4）先做一次 `hedgehog`/`unlock` 验签，全过才会在 `0x41200()==0 && [0xe9cd8]==0` 时写 devinfo 0x0d=0x0e=1。fastboot 命令表中没有别的写解锁状态入口。
- `unlock`/`unlock2`/`edl`/`vivoroot` 是 ABL `.data` 0xd9560 起的静态记录表（0x68 步长），不是可写变量；`unlock/unlock2`→`hedgehog`，`vivoroot`→`donuts`，`engineermode`→`kangaroo`。
- `frp`/`secure` 走 GUID `fe2555be-d716-4686-b9d0-79db5921b70d` 的记录协议，后端是块设备/分区句柄，不是 uefivarstore。
- `IsAllowUnlock` 来自 `frp` 记录末字节 bit0，但未被任何解锁路径引用，语义未决（[docs/26](26-os4-lock-state-upstream.md)、[docs/27](27-os4-frp-record-loader.md)）。
- 启动链：ABL 由 UEFI PILDxe 对 `[ABL]` 条目（PartiGuid=abl_a type GUID、`Unlock=Yes`）做 AuthAndReset，认证在 TZ/hyp（hyp 有 `qhee_hyp_client_pil_auth_continue`，tz 有 `Failed to authenticate`）；`Unlock=Yes` 语义未解。

### 6.2 UEFI / BDS

- `uefi.img` 带完整验签栈（rsa/cert/X509/SCM/verify）；`abl/uefi/imagefv` 哈希段内含 sha384(FV) 与 3 张 vivo X.509 证书（kalama Root CA→Attestation CA→vivo）。
- QcomBds（0x2034 主函数）正常启动先走 `DefaultBDSBootApp`（0x1f0c→0x6880→0x14c84，FV GUID `046fae99-cf2e-49ed-a6a8-a1488b7e80d3`）加载 LinuxLoader，**在 BootNext/BootOrder 代码之前**；BootNext 循环（0x21c0 之后）正常启动很可能不执行。
- UEFI 变量服务（VariableDxe）经 SCM 调 TA `qcom.tz.uefisecapp`（GUID `77ed108d-8524-4b8b-9d2e-34987aecb9c1`，cmd 6，0x8000/0x8001 Get/SetVariable），持久化在 QSEE storage（RPMB 类）；`uefivarstore` 是 ABL/XBL 的 PTBL 4 分区×2 bank 变量库，ABL 直接读 `GpuConfiguration`/`HwFenceConfiguration` 拼 cmdline。
- `RWDeviceState`：非安全掩码 0x8703 非零 → 固定走 devinfo（本机 0xC0C54 & 0x8703 ≠ 0，logfs 每次 `Succeed using devinfo!`）。

### 6.3 verity 与 oem 内嵌 vbmeta

- fstab 中 oem/vgc 标 `vverify`（同 verify，flags bit6）；`fs_mgr_setup_verity` → `fec_open` → `parse_vbmeta_from_footer` + `parse_avb_image`，读的是分区末尾 AVB footer 指向的**内嵌 vbmeta**，不是独立 `vbmeta_oem_a`。
- 校验器无公钥锚定：`avb_vbmeta_image_verify(vbmeta,size,NULL,NULL)` 只要求返回码 <2（alg=0 返回 1、自签名返回 0）。
- 但真机：alg=0 三种形态、自签名 alg=1 两种镜像全部启动失败（TestB 只改 4 字节 algorithm_type 即失败），libfec 侧 `fec_open=0`、handle 一致。结论：拒绝发生在 userspace 之前（ABL/UEFI 或 bootloader 的锚定校验）。alg 家族路线到此结束。
- dm-verity 侧：`veritymode=logging` 被 init 采纳，但 `dm_verity_fec_vivo` 对单字节/256B/4KB/118KB 篡改全数 FEC 纠正还原；dm-linear 只读，底层 super 可写但会被 FEC 还原。

### 6.4 持久 root 路线（未成功）

- 思路：重算 oem 分区哈希树 + 改内嵌 vbmeta + 注入 `oem.prop`（`ro.debuggable=1`/`ro.secure=0`）。
- 第一次实验失败根因：改了数据和新 root（807d…），没改内嵌 vbmeta（仍为旧 alg=1 签名，root 02f7…）→ 校验失败回 fastboot。
- 修复后做 alg=0 / 自签名 alg=1 隔离试验（TestA/B/C），全部失败（见 6.3），路线判死。即使成功也只是持久 adb root，不等于 Bootloader 解锁，KernelSU 自动加载仍未解决。

## 7. 事故与恢复记录

| 事件 | 后果 | 处置 |
|---|---|---|
| 无参 `oem set-gpu-preemption` 写空 `GpuConfiguration` | `msm_kgsl.preempt_enable=` 空值 → GPU/EGL 崩溃循环 | `oem set-gpu-preemption 1` 修复（[docs/34](34-gpu-preemption-crashloop-fix.md)） |
| 多次编辑 `uefivarstore` 的 `GpuConfiguration` | recsize 变 94（非 4 对齐）→ ABL 写命令全长度失败 | 恢复 Android 后把 recsize 改回 84（[docs/41](41-oem-experiment-failure-and-recovery-kit.md)、[docs/45](45-alg0-embedded-vbmeta-attempt-failed.md)） |
| 写 `oem_a` 数据 + 改独立 `vbmeta_oem_a` | Android 不能启动，停 ABL fastboot | fastbootd 自恢复通道回刷官方 oem_b；原始 64KB vbmeta 回写（[docs/41](41-oem-experiment-failure-and-recovery-kit.md)） |
| 写 super 的 PNG 数据块（verity/FEC 实验） | 已按原字节备份写回，FEC 亦会还原 | 已回退（[docs/40](40-day2-capabilities-and-blockers.md)） |
| 刷 `misc-clearonce.img` | 仅清 BCB，低影响 | 备份 misc 可恢复 |

## 8. 当前设备状态（收尾时）

- 系统：`PD2337_A_14.0.18.7.W10.V000L1`，slot `_b`，Android 正常启动。
- 锁态：`verifiedbootstate=green`、`flash.locked=1`、`ro.debuggable=0`、`ro.secure=1`、`veritymode=enforcing`、SELinux Enforcing。
- cmdline 仅 `msm_kgsl.preempt_enable=1`，无注入 token。
- `oem_b` 为官方镜像；`vbmeta_oem_a` 已回写原始 64KB；`GpuConfiguration` recsize 已恢复 84（HwFenceConfiguration 保留 59B orange 旧值，无害）。
- `/data/local/tmp` 测试文件与 parse_test 已清理。

## 9. 最终判定与后续建议

1. **真 Bootloader 解锁**：没有高概率路线。ABL 的 RSA 票据鉴权（hedgehog）+ TZ/hyp PIL 认证 + signed vbmeta 链 + 全 0 的 secure 分区构成完整闭环；唯一有代码证据的新入口是 `unlock_vivo`→`0x831a4` 越界拷贝，但受 canary 保护、输入可控性未证、且单次执行不等于跨重启持久解锁，估计最终概率 ~5–10%，不建议作为主线。
2. **alg=0 / 自签名内嵌 vbmeta 持久 root**：已判死（bootloader 锚定 OEM 公钥）。
3. **仍值得做（若要继续）**：恢复设备后，走 99491 临时 root → 给 stage 加直接 exec 并补 `CapBnd` bit16 / 清 uid，运行 `ksud late-load --kmi android14-6.1` 得到 KernelSU 临时 root（重启后需重跑）；成功率主观估计 50–70%，风险是模块加载与 SELinux 切回 Enforcing 可能触发内核 panic。
4. **保留的未决线索**（低成本、低期望）：`unlock_vivo` 输入面；`vivoroot` token 来源；`dm_verity_fec_vivo` 格式；`Unlock=Yes` 语义；QSEECom 直连 TA。
5. **资产处置建议**：大体积非关键镜像（modem/recovery 转储、与官方镜像重复的副本、第三方 GBL 仓库克隆）已删除；保留 `persistent_root_plan`、`recovery`、各 stage 转储与 UEFI 解包作为证据。

## 10. 工作区整理记录（2026-12-16）

- 清理前约 3.0 GB / 9138 文件；清理后约 1.0 GB / 1022 文件。
- 删除项：`device_dump` 的 modem_a/b（1024 MB）、recovery_a/b（384 MB）、与 `out/images` 同哈希的 boot/vendor_boot/dtbo/init_boot 8 个镜像（448 MB）；同哈希 qmcs 副本 4 份（120 MB，保留 `out/qmcs_efi.img` 与 `device_dump/stage-20261215/qmcs.bin`）；`third_party/gbl_root_canoe`（94.6 MB，已证伪路线的外部克隆）；3 个 `__pycache__`。
- 保留：persist、各 stage 日志与 uefivarstore bank、uefi_unpack、persistent_root_plan、recovery、logs、hapt-99491、ghostlock-oneplus、vivo_unlock_NekoYuzu。
- 此前未提交的 docs/24–45 与脚本已提交到 Git（commit `38b5b53`）。
