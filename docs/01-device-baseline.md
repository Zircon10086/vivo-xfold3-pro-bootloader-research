# 01 · 设备基线（PD2337B）

> 2026-11-30 记录。数据来源：设备更新界面截图 + 待补的 adb/fastboot 实测。

## 已知

| 项 | 值 |
|---|---|
| 市场名 | vivo X Fold3 Pro |
| 型号代码 | PD2337B |
| 当前系统 | OriginOS 6 / Android 16 |
| 当前构建 | `PD2337B_A_16.2.18.6.W10.V000L1` |
| 待分析包 | `PD2337B_A_15.1.19.1.W10.V000L1`（OriginOS 5 / Android 15） |
| 包大小 | 8.1 GB（更新器显示） |
| 更新器提示 | 「降级会清除手机数据，降级前请做好备份」 |

## 待测（用 adb/fastboot 补）

```bash
adb shell getprop ro.product.device          # 期望 PD2337B
adb shell getprop ro.build.display.id
adb shell getprop ro.boot.slot_suffix
adb shell getprop ro.boot.flash.locked
adb shell getprop ro.boot.verifiedbootstate
adb shell uname -r
adb reboot bootloader && fastboot getvar unlocked
```

## 需要确认的三个前提

1. `fastboot getvar unlocked` 当前是否为 `no`（未解锁）。
2. Recovery 是否有独立的「清除所有数据」。
3. 能否拿到临时 root（决定 devinfo 能否写入）。

如果第 2 或第 3 条不满足，先不要走 devinfo 路线。
