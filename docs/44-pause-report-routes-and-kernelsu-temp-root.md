# 44 · 暂停报告：本轮工作、冒险操作、路线判断与 KernelSU 临时 root 可行性（2026-12-15 19:45）

> 用户 19:37 左右要求暂停本地分析并人工修复手机。本文件仅整理已有证据（+ 少量离线查阅），**19:35 之后未再对设备做任何操作**。

## 1. 当前设备状态

- 19:19：仍可在 ABL fastboot 看到设备（slot a、unlocked:no）。
- 19:31–19:35：`fastboot devices`/`adb devices` 为空、PnP 无 `VID_18D1/05C6/2D95`；设备已不在 USB（疑似用户取走或耗电关机）。
- 用户正在人工修复中。

## 2. 冒险操作与当前后果（本会话）

| # | 操作 | 风险/后果 | 现状/处置 |
|---|---|---|---|
| 1 | `oem set-gpu-preemption` 无参调用（较早已发生） | 写空 `GpuConfiguration` → `msm_kgsl.preempt_enable=` → GPU 崩溃循环 | 已用 `oem set-gpu-preemption 1` 修复（docs/34） |
| 2 | 多次直接编辑 `uefivarstore` 的 `GpuConfiguration`（注入 cmdline 片段/恢复基线） | 最后一次 `recsize=94`（非 4 对齐，原始 84）→ ABL `oem set-gpu-preemption` 全长度失败（`Set GPU HW Preemption: : failed!`）；**不影响 ABL 启动读取** | 需 Android root 后回写 `device_dump/stage-20261215-4/uefivarstore.bin` 或修 recsize |
| 3 | 写入 `HwFenceConfiguration`（58B orange 值）、`DisplayPanelOverride` | 低；HwFence getter 初值 0x20 读不下，无实际 cmdline 效果；DisplayPanelOverride 已清 | 可在 root 下清理/忽略 |
| 4 | 为 dm-verity/FEC 实验写底层 super 的 PNG 数据块 | 已按原字节备份写回；FEC 本身也会恢复 | 已回退（docs/40 §5） |
| 5 | fastbootd 验证解锁后 `fastboot flash misc out/misc-clearonce.img` | 仅清 BCB 的测试镜像；当时设备正常启动；**未见单独回写原始 misc**（该分区当时本就带旧实验残留） | 低影响；备份 `device_dump/stage-20261215/misc.bin` 可恢复 |
| 6 | **把 `oem_a` 前 2,265,088 B 改成修改版（oem.prop 注入 + 新树 root 807d…），同时改物理分区 `vbmeta_oem_a` 的 root** | **Android 不能启动**：内嵌签名 vbmeta（0x229000，旧 root 02f7…）未改 → 校验失败 → 回 fastboot | **当前主要故障**；恢复包 `out/recovery/`；未写 userdata；详见 docs/41 |
| 7 | 反复在 ABL fastboot 执行 oem 命令 / 重启 / 进 fastbootd | 未改锁态；无持久提交 | 无 |
| 8 | 未做：写 `abl*/xbl*/tz/keymaster/uefisecapp/secure/devinfo/boot`、擦 userdata、EDL、刷 patched ABL | —— | —— |

## 3. 解锁路线判断（截至 19:35 的证据）

| 路线 | 现状/依据 | 希望（主观估计） |
|---|---|---|
| RSA 解锁票据伪造（`secure` + seed_token，hedgehog 2048-bit） | 无 vivo 私钥；`secure` 全 0；`0x831a4`/`0x83788` 未逐行审完（若实现对 padding/哈希有缺陷是唯一小口子） | **极低（0–2%）** |
| 只写 devinfo 0x0d/0x0e | 6.1 ABL `check_device_unlock_auth` 失败且 w19=1 → “device is unlock, do not allow boot!” | **0** |
| `vivo_bsp unlock_vivo` → `0x831a4` 前缀 memcpy（只查 len>0x200、无上界；栈 canary 为静态 `0xc0c0c0c0`，可从 ABL .data 0xd5008 读出） | 理论可 ROP；但需证明 `w2=[0xf5200]`/固定缓冲 `0xf575a` 可由 fastboot `download:` 数据控制；且单次 ABL 代码执行≠持久解锁（重启仍要过 unlock_auth/PIL） | 代码执行 ~10–20%；**最终持久解锁 ~5–10%** |
| 旧版 vivo 签名 ABL（过 PIL，但若旧逻辑不校验 unlock_auth） | 未查；X Fold3 Pro 首发即 Android 14/6.1，概率低；需对比 OS4/OS5 及更早 ABL 的解锁逻辑 | ~0–5%（成本低，可做） |
| persistent root 后改 **UEFI/LinuxLoader/imagefv 等 pre-ABL 镜像**（若未被 XBL/TZ 认证） | 未知；需恢复后验证启动链信任边界；若可改则可持久 patch unlock 检查 | 未知（<10–20%） |
| TZ/hyp/QSEECom/TA | `TZCom_getRootEnvObject ret=1`；PIL 认证在 TZ；无进展 | 极低 |
| cmdline 伪造 / fastbootd 解锁 / devinfo / secure 单独使用 | fastbootd 仅用户态误判；`secure` 需签名；均不改变真实锁态 | 0（但对刷分区有用） |

**综合判断**：真正的 Bootloader 解锁**目前没有高概率路线**；唯一有新证据的入口是 ABL `unlock_vivo` 的越界拷贝（可做实验），但即便拿到 ABL 代码执行，“跨正常重启保持”仍大概率要再突破 PIL/TZ 或找到旧版弱 ABL。建议把它作为低概率探索项，不再作为主线；主线改为**可落地的 root 路线**。

## 4. 临时 root → KernelSU 临时 root（LKM late-load）可行性

### 4.1 事实

- 本机 99491 临时 root：可稳定拿 in-process euid0 + 补出的 caps（`CapEff=0x0005000e0005000e`，含 CAP_SYS_MODULE；`CapBnd` 仅 0xe）；stage 守护进程可提供 uid0 命令通道；经 `sh -c` exec 后 euid/CapEff 掉回 2000/0（docs/32 §1.3）。
- 内核（从 OS4 `out/os4-vmlinux.elf` 解出 IKCONFIG）：`CONFIG_MODULES=y`、`CONFIG_MODULE_SIG=y`、**`# CONFIG_MODULE_SIG_FORCE is not set`**、`CONFIG_MODVERSIONS=y`、`CONFIG_KALLSYMS=y/all`、`CONFIG_MODULE_SIG_ALL=y`、`CONFIG_MODULE_SIG_PROTECT=y`；内核 6.1.57-android14-11 → KMI 应为 **android14-6.1**（需在设备上 `ksud boot-info current-kmi` 确认）。
- 其他锁 BL 机型的成熟做法：内核漏洞 root → 在 root 态运行 `ksud late-load --kmi <KMI> --allow-shell --package-name me.weishu.kernelsu` → 加载 `kernelsu.ko`（LKM），得到**活的 KernelSU**（`su` 授权、模块、管理器）直到重启；成功判据：`ksud debug info` 显示 `lkm:true late_load:true runtime_mode:late-load`，`/system/bin/su -c id` 为 `u:r:ksu:s0`。late-load 后 SELinux 会按设计回到 Enforcing。vermagic/modversions 不一致不等于加载失败（其 loader 走 kallsyms + capsule）；但需要以 **root** 执行 ksud。
  参考：<https://raw.githubusercontent.com/hui191/cve-2026-43499-aak-an00/main/docs/05-KernelSU-late-load.md>、<https://github.com/mrlihx/galaxy-s24-e1q-dzj3-temp-root>、<https://github.com/wanwuzhishi/ksu-root>、<https://kernelsu.org/guide/installation.md>
- 我们的卡点：当前 root 只在 99491 进程内有效；`sh -c` 下 exec 会掉 euid/caps；且 CapBnd 仅 0xe（exec 后受 bounding 限制，可能拿不到 CAP_SYS_MODULE）。

### 4.2 可行路径（恢复 Android 后）

1. 先跑 99491 链（permissive + stage 守护进程，docs/32）。
2. 推 `ksud` + 对应 KMI(android14-6.1) 的 `kernelsu.ko`/构建到 `/data/local/tmp`，安装 KernelSU 管理器 APK。
3. **解决“以 root 执行 ksud late-load”**：
   - 优先：给 stage 加一个**直接 exec（不经 sh）**命令，验证直接 exec 是否保留 euid0；若保留，再给 cred 的 `cap_bset` 补上 bit16（CAP_SYS_MODULE）——99491 的固定字写原语可以在 `cred+0x42` 写入 `05 00 0e 00 00 00 00 00`，推得 bset 含 bits 16/18/33–35（与现有写 `cred+0x3e` 的 0xe 位组合）；也可能需要把 uid/suid 清零让 exec 后保持 uid=0。成功后直接 exec `ksud late-load ...`。
   - 备选：把 late-load 的 `init_module` + capsule/reboot(142) 握手实现在 stage 进程内（更复杂）。
4. 验证：`ksud debug info`、`/system/bin/su -c id`、`/data/adb` 是否存在；再测管理器授权与重启后消失（正常）。

### 4.3 判断

- **可行且值得做**：若第 3 步打通，KernelSU 的临时 root 是**稳定的**（任意进程经 `/system/bin/su` 拿 root，直到重启），不是“执行完就失去 root”。成功率主观估计 **50–70%**（最大不确定：vivo 6.1.57 的 PGO/CFI 内核对 KernelSU LKM 的兼容性；`CONFIG_MODULE_SIG_PROTECT=y` 的具体影响；能否以 root exec；风险是加载模块/SELinux 切回 Enforcing 可能暴露内核堆/锁问题导致 panic，需在恢复好设备后谨慎试）。
- 若想**每天开机都有 root**：另一条是先在恢复后验证 `oem` alg=0 内嵌 vbmeta 的持久 root（docs/42；`ro.debuggable=1`/`ro.secure=0` → 每次启动 `adb root`），再在启动后自动跑 `ksud late-load`；这比 99491 更稳定，但**仍不是 Bootloader 解锁**，且上机有失败回退风险，需先做 fastbootd 自恢复保险（`out/persistent_root_plan/README.md`）。
