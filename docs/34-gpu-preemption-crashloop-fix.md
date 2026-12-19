# 34 · GPU preemption 误写入导致的崩溃循环：取证与修复（2026-12-15）

> 现象：17:07 起手机开机短暂显示壁纸后黑屏，adb 频繁掉线，系统服务循环崩溃；用户要求暂停研究先修手机。
> 结果：**已修复**，设备正常进入桌面并稳定运行（boot_id `a00af59d-…`，17:23 截图确认，验证期间无新崩溃）。
> 触发源：15:12 测试 CVE-2026-24087 候选命令时发送了无参数的 `oem set-gpu-preemption`。

## 1. 现象与直接证据

- crash 日志（`logs/crashloop-crash-20261215.txt`、`logs/crashloop2-20261215/crash.txt`）反复出现：
  - `system_server` RenderThread：`Abort message: 'Failed to create context, error = EGL_NOT_INITIALIZED'`（libhwui `EglManager::initialize()`，17:07–17:17 每轮 4 次）；
  - `vendor.qti.camera.provider-service_64`（RawShot/DefThrd）：`SIGSEGV` 空指针，栈 `libOpenCL_adreno.so → libCB.so → libgsl.so (gsl_context_create)`；
  - `vendor.vivo.hardware.camera3rd.provider`：`SIGABRT`（libvcap_core `__kmp_abort_process`）；
  - `init` SIGABRT（crash_dump failed）伴随重启。
- 崩溃前 10 秒左右 `system_server` 的 SystemUI/Launcher 渲染上下文创建失败 → system_server 死亡 → 界面崩溃 → 循环。
- 设备当时无 GPU 驱动节点：`/dev/kgsl-3d0` 不存在、`/sys/module/msm_kgsl` 不存在、`/proc/modules` 无 `msm_kgsl`；但模块文件 `/vendor_dlkm/lib/modules/msm_kgsl.ko` 存在。

## 2. 根因链

1. **15:12:16** 在 fastboot 模式发送 `oem set-gpu-preemption`（不带参数），返回 `OKAY`。
2. 该命令的 ABL handler（RVA `0xabb7c`）引用 UTF-16 变量 `GpuConfiguration`，并拼接 ASCII 串 ` msm_kgsl.preempt_enable=`（RVA `0xd41d0`）；读该变量的函数在 RVA `0x38190`。
3. 无参数调用后，ABL 在每次启动的 `/proc/cmdline` 追加了 `msm_kgsl.preempt_enable=`（空值）。对比 12/14 基线 `logs/device-baseline-20261214.txt` 中无此 token。
4. 空值对 `msm_kgsl` 模块参数非法 → `msm_kgsl.ko` 加载失败 → 无 GPU 设备节点/驱动 → EGL/OpenCL 初始化失败 → system_server、camera HAL 崩溃循环（与第 1 节栈完全对应）。
5. 时间吻合：`oem set-gpu-preemption`（15:12）后设备一直停在 fastboot，16:56 重启进 Android 是第一次带 `msm_kgsl.preempt_enable=` 的启动（临停研究前那次重启）。

## 3. 修复与验证

- 操作：`adb reboot bootloader` → `fastboot -s <serial> oem set-gpu-preemption 1`（返回 OKAY）→ `fastboot reboot`。
- 修复后实证：
  - `/proc/cmdline`：`msm_kgsl.preempt_enable=1`；
  - `/sys/module/msm_kgsl` 存在；`/proc/modules` 含 `msm_kgsl … Live`（被 msm_drm/msm_hw_fence 等依赖）；
  - `/dev/kgsl-3d0` 出现（464,0）；
  - `/sys/module/msm_kgsl/parameters/preempt_enable` 参数存在；
  - 启动后 uptime 2+ 分钟无新增 Fatal signal / `EGL_NOT_INITIALIZED`（crash 缓冲中仅剩 17:21:47 之前旧启动的 init 记录）；
  - `logcat -d` 中 `EGL_NOT_INITIALIZED` 计数 0；截图确认桌面/负一屏正常显示（`logs/crashloop2-20261215/screen-after-fix.png`）。
- 没有恢复出厂设置，也没有动 qmcs/misc/uefivarstore 的现有内容。

## 4. 教训 / 后续注意

- `fastboot oem` 命令即使返回 OKAY 也可能**写入持久 UEFI 变量**；测试 OEM handler 前先确认参数要求与副作用，并在重启后立刻 diff `/proc/cmdline` 与基线。
- `msm_kgsl` 是 `vendor_dlkm` 模块；模块参数来自 boot cmdline 时，空值/非法值会让模块加载失败，表现是 GPU/EGL/OpenCL 一连串用户态崩溃而非直接内核 panic。
- 当前设备：locked、unlocked=no、仍可由 99491 获得临时 root；本轮未继续 P0 线路。
- 修复后注意：`GpuConfiguration` 现在是 `"1"`（preempt_enable=1）。尚未验证把它彻底删除（恢复无参数状态）的影响；如需回到完全无参数基线，只能从备份 uefivarstore 恢复或在 UEFI 层删除变量，留待后续判断。
