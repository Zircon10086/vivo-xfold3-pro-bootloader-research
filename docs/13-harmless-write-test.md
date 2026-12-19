# 13 · 无害写入试验结果（uefivarstore）

> 2026-11-30 18:55 · 已完成：写入 → 重启 → 校验持久化

## 1. 试验设计

不碰 BootOrder / BootNext / devinfo，只往 `uefivarstore` 里加一个未知变量 `TestVar`（GUID `8be4df61-93ca-11d2-aa0d-00e098032b8c`，值 `HELLO`），验证三件事：

1. 临时 root 能否安全写回 `uefivarstore`；
2. 写回后设备能否正常启动；
3. 变量能否在重启后保留（证明确实被 UEFI 读取）。

## 2. 执行记录

| 步骤 | 结果 |
|---|---|
| 构造镜像 | `varstore_fs.py unpack → set TestVar → pack`，`selftest` 返回 **IDENTICAL**；镜像 524,288 B，sha256 `7777d2c2aee3c32f…` |
| root 写入 | 在 99491 的 uid0 进程内直接写 `/dev/block/by-name/uefivarstore`，`write_rc=524288` |
| 回读 | 写入后立即 dump，sha256 与写入镜像完全一致 |
| 重启 | Android 正常启动（`sys.boot_completed=1`，`PD2337_A_14.0.18.7`） |
| 持久化 | 重启后 dump + unpack，`TestVar=HELLO` 出现在 6 个 bank 中，镜像 sha256 不变 |

## 3. 同时验证的坏消息

锁态 fastboot 的 `flash` 被拒绝：

```
fastboot flash uefivarstore device_dump/uefivarstore.fresh.img
Sending 'uefivarstore' (512 KB)  OKAY
Writing 'uefivarstore'           FAILED (remote: 'Flashing is not allowed in Lock State')
```

即：**写坏后不能靠 fastboot 恢复 uefivarstore**，只能靠 Android 启动后临时 root 恢复。

## 4. 结论

- `uefivarstore` 可以安全地从 Android root 写入，且未知变量不影响启动；`varstore_fs.py` 的打包/CRC 是可靠的。
- 这为 BootNext/`Boot####` 试验提供了写入通道。
- 风险边界不变：一旦改动导致 Android 无法启动，fastboot 不能恢复，只能依赖「BootNext 一次性 + BDS 回落默认启动项」的设计。

## 5. 下一步（BootNext 试验）需要补齐

1. 一个无害测试 EFI（PE32+ AArch64、只返回），放到 qmcs FAT；
2. 构造指向该文件的 `Boot####`（需要 qmcs 的 GPT 分区号/LBA/GUID 设备路径）；
3. 只写 `BootNext`（一次性），不改 BootOrder；
4. 重启观察：是否加载测试 EFI、返回后是否回落 stock 启动。

关键未知：stock BDS 是否读取 `uefivarstore` 中的 `Boot####`/`BootNext`（如果它根本不读，这条路线直接判死）。
