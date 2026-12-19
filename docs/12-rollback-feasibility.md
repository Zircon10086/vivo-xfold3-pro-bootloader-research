# 12 · 路线 B 的失误回退能力评估

> 2026-11-30 19:00 · 仅分析，未做任何设备写入

## 1. 路线 B 需要动什么

| 操作 | 目标 | 失败后果 |
|---|---|---|
| 改 `uefivarstore` | 增加一个 `Boot####`（指向 qmcs 上的 patched LinuxLoader） | 变量库损坏 → BDS 找不到启动项，可能无法进系统 |
| 写 `qmcs`（FAT） | 放入 patched `LinuxLoader.efi` | qmcs 不是正常启动路径，通常不影响 stock 启动；但若 BDS 扫描它则可能影响 |
| （可选）改 `devinfo` | 让 AVB 跳过校验 | 会触发 ABL 的 RSA 鉴权，**不要做**；patched LinuxLoader 已绕过鉴权 |

## 2. 可用回退通道（按可用性排序）

### 2.1 系统仍能启动 → 有临时 root → 可直接恢复（最可靠）

- 99491 链路可再次拿到 uid0；用 `dd` 把备份写回 `uefivarstore` / `qmcs` 即可。
- 备份已在 `device_dump/`，哈希见 `docs/10`。
- 前提：Android 能起来。若 BootNext 指向的 EFI 失败后 BDS 能回落到默认启动项，这一条就成立。

### 2.2 Recovery（硬件键）

- Recovery 是独立启动目标，通常由 ABL 根据 BCB/按键选择，**不依赖 BootNext**。
- 但 vivo recovery 没有 adb shell，只能清数据/修复系统；**不能直接恢复 uefivarstore**。
- 若 recovery 的「系统修复」会重刷固件并重建变量库，可作为兜底（会清数据，且是否重刷 uefivarstore 未验证）。

### 2.3 Fastboot（锁态）

- ABL 内明确有这些字符串：
  - `Flashing of %s is not allowed in %a state`
  - `Erase is not allowed in Lock State`
  - `Command is not allowed in Lock State`
- 说明**锁态下 fastboot 的 flash/erase 很可能被整体拒绝**；`fastboot flash uefivarstore backup.img` 大概率不可用。
- 具体是否有分区白名单未验证；验证本身需要一次写入。

### 2.4 9008 / EDL

- vivo EDL 需要签名 firehose，公开不可得；**不能作为回退手段**。

## 3. 结论

| 场景 | 能否方便回退 |
|---|---|
| EFI 启动失败但 BDS 回落到 stock → Android 正常 | ✅ 可以（临时 root + 备份） |
| Android 起不来，但 recovery 可用 | ⚠️ 只能清数据/修复，不能精确恢复变量库 |
| Android 起不来，只能 fastboot | ❌ 锁态大概率禁止刷写，无法恢复 |
| 两者都不可用 | ❌ 无 9008，基本是砖 |

**一句话**：回退是否方便，取决于「写坏之后 Android 还能不能启动」。这是路线 B 的核心风险。

## 4. 降低风险的设计（如果要走 B）

1. **只写 BootNext（一次性）+ 新增一个 Boot####**，不改 `BootOrder`、不改默认启动项、不改 `devinfo`。
   - 失败后下一次启动应回落到原默认项（stock 系统）。
2. **先放一个“无害测试 EFI”**（只打印并返回），验证 BDS 是否会加载它、失败后是否回落；确认机制后再换 patched LinuxLoader。
3. **qmcs 写入前备份整分区**；qmcs 当前为空，写入失败的影响面小于 uefivarstore。
4. **利用双 bank/CRC**：`uefivarstore` 有两份表副本，uefisecapp 有 `Table Copy %d corrupted` / `CRC Failed` 的回退逻辑；只改一个 bank 可降低写坏风险（需要离线构造）。
5. 保证电量充足，写入过程不断电。

## 5. 尚未验证、但决定成败的两点

1. 锁态 fastboot 是否真的禁止 `flash uefivarstore`（字符串强烈暗示禁止，但未实测）。
2. BootNext 指向的 EFI 失败后，BDS 是否**自动回落到默认启动项**（而不是停在菜单/黑屏）。

这两点都可以通过一次“无害 EFI + 一次性 BootNext”的试验来验证；但试验本身已经是设备写入，需要你确认是否越过刷机边界。
