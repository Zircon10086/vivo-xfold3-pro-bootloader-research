# 02 · 分析计划（复用 PD2266 方法）

> 目标：在不改动设备的前提下，先判断 PD2337B 是否适用 devinfo 路线。

## 步骤

### A. 包分析（只读）

1. 校验 zip 的 MD5/SHA256 与更新器记录。
2. `7z e <zip> payload.bin payload_properties.txt`。
3. `payload-dumper-go -o images payload.bin`。
4. 记录：镜像清单、`boot.img` 内核版本、`abl.img` 大小与哈希。

### B. ABL 分析

1. 确认 `abl.img` 结构：ELF32 → FV → LZMA 段 → 内层 FV → LinuxLoader PE。
2. 在 PE 中定位 `ANDROID-BOOT!` 字符串与 `CompareMem(..., 13)` 调用点。
3. 确认命中的代码路径是否直接读取 `devinfo+0x0d/0x0e`，是否引入 CRC/签名校验。

### C. devinfo 布局

需要设备（root 或至少 fastboot 可读）：

```bash
adb shell su -c "dd if=/dev/block/by-name/devinfo of=/data/local/tmp/devinfo.img bs=4096 count=1"
adb pull /data/local/tmp/devinfo.img
od -An -tx1 -N32 devinfo.img
```

- 与 PD2266 的布局（magic @0x00、0x0d/0x0e 标志、0x0f=1、0x90=1）对比。
- 若布局不同，先找 ABL 中实际的标志偏移，再考虑写入。

### D. 解锁可行性判定

| 判据 | 结果 |
|---|---|
| ABL 是否 magic-only | 是/否 |
| devinfo 标志偏移 | 0x0d/0x0e 或其它 |
| recovery 清数据入口 | 有/无 |
| 临时 root | 可得/不可得 |

全部满足才进入实际写入阶段；否则记录「不可行」或寻找替代。

## 工具

沿用 `C:\AndroidBuild`（JDK 21/25 + SDK 37.2 + NDK 27.3 + Gradle 9.7.1）与 GhostLock 构建产物。
