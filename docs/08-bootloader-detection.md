# 08 · Bootloader 检测点分析（设备实测）

> 2026-11-30 18:05 · 基于设备当前 OS4 `PD2337_A_14.0.18.7` / 内核 `6.1.57` 的实机分区导出
> 导出物：`device_dump/`（52 个分区镜像，约 2.0 GB，root 进程内直接读块设备）
> 分析对象：`device_dump/abl_a.img`（与包内 `abl.img` 前 401,408 字节完全一致，其余为 0 填充）

## 1. 设备分区导出结果（关键项）

| 分区 | 大小 | 说明 |
|---|---|---|
| abl_a / abl_b | 16,777,216 | ABL（ELF + 0 填充） |
| xbl_a / xbl_b | 7,340,032 | XBL |
| uefi_a / uefi_b | 5,242,880 | UEFI |
| tz_a / tz_b | 4,194,304 | TEE |
| keymaster_a / _b | 待查 | Keymaster TA |
| vbmeta_a / _b | 65,536 | AVB |
| boot_a / _b | 100,663,296 | 内核（boot_a 哈希与包内 boot.img 一致） |
| devinfo | 4,096 | magic + 0x0d/0x0e/0x0f/0x90 |
| secdata | 28,672 | 安全状态数据 |
| secure | 10,485,760 | 安全分区 |
| connsec / storsec | 131,072 | 连接/存储安全数据 |

当前 devinfo：`0x0d=00`、`0x0e=00`、`0x0f=01`、`0x90=01`（未解锁，设备正常启动）。

## 2. ABL 中的解锁检测逻辑（证据）

以下字符串均来自 `abl_a.img`，VA 与文件偏移一致：

| VA | 字符串 | 引用点 |
|---|---|---|
| 0xb231c | `device is unlock,do not allow boot!` | 0x785a8 |
| 0xb56c3 | `IsAllowUnlock is %d` | 0xa895c |
| 0xb3ea6 | `save unlock auth begin` | 0xa90c8 |
| 0xb6db5 | `clear unlock auth end` | 0xa9580 |
| 0xb781c | `check_device_unlock_auth done` | 待定位 |
| 0xc6b84 | `verify pass in unlock!` | 0x78428 |
| 0xbd7b7 | `device is locked but auth is not cleared, need to clear again!` | 0x784b8 |
| 0xb699c | `clear auth failed!` | 待定位 |
| 0xb696c | `Fail to read secure partion,ret:%d,readback:%d` | 0x783d4 / 0xa5040 |
| 0xb1121 | `secure_status = 0x%x` | 待定位 |
| 0xbbd85 | `androidboot.device.authstate=` | 待定位 |
| — | `SecData is enforcing, Enforcing device` | — |
| — | `ReadPersistentValue DeviceInfo not initalized` | — |

### 2.1 启动决策中的拒绝路径

在 0x78394–0x785dc 的函数里：

```
0x78564: cbz w21, 0x785dc        ; w21 == 0 -> 跳过
0x78568: tst w19, #0xff
0x7856c: b.eq 0x785dc            ; w19 == 0 -> 跳过
0x785a8: adrp x1, 0xb2000
0x785b0: add  x1, x1, #0x31c     ; "device is unlock,do not allow boot!"
0x785b4: bl   0x15c4             ; 打印
0x785c4: 断言/致命路径（行号 2708）
```

`w21` 来自“读安全分区/鉴权是否失败”的路径（0x783d4 打印 `Fail to read secure partion` 后置 1）；`w19` 是解锁状态。
即：**解锁状态 + 鉴权读取/校验失败 → 拒绝启动**。这与我们“写 devinfo 0x0d/0x0e 后只进 fastboot”的现象完全对应。

### 2.2 解锁鉴权状态机

- `save unlock auth begin` / `save unlock auth Fail` / `save unlock auth end`：官方解锁流程会保存一份“unlock auth”。
- `clear unlock auth end` / `clear auth failed!`：锁定流程会清除它。
- `device is locked but auth is not cleared, need to clear again!`：锁定时若 auth 残留，要求重新清除。
- `verify pass in unlock!`：解锁态下鉴权通过。
- `IsAllowUnlock is %d`：允许解锁的判断结果。
- `androidboot.device.authstate=`：把鉴权状态通过 cmdline 传给内核。
- `SecData is enforcing` / `ReadPersistentValue DeviceInfo`：鉴权状态涉及 secdata / RPMB 持久值。

## 3. 结论

1. **存在明确的 Bootloader 解锁检测**：不在内核，而在 ABL 的 `device is unlock,do not allow boot!` 路径。
2. **6.1 ABL 不只认 devinfo 的两个字节**：它要求解锁状态与一份“unlock auth / secure state”一致；仅改 `0x0d/0x0e` 会让状态不一致，ABL 直接拒绝启动（落到 fastboot），而不是像 5.10 那样进修复屏。
3. 这解释了为什么公开资料里没有 6.1 的 devinfo 解锁成例：5.10 的“两字节解锁”在 6.1 上被鉴权状态机补上了。
4. 鉴权数据可能位于 `secdata` / `secure` / `persist` 或 RPMB（`ReadPersistentValue DeviceInfo`），是否可伪造取决于它是否被 TEE/签名保护——目前看大概率不可伪造（需要官方 `vivo_bsp unlock_vivo` 的签名 token）。

## 3.1 鉴权检查函数（0xa8d60）——RSA 签名验证

启动决策函数在 0x784c0 调用 `0xa8d60`，返回值非 0 时置 `w21=1`，随后与解锁状态 `w19` 一起触发 `device is unlock,do not allow boot!`。

`0xa8d60` 的关键动作：

```
a8d60: sub sp, sp, #0x40
a8d70: adrp x0, 0xc9000 ; add x0, x0, #0xdba     ; 取某个变量/数据结构
a8d80: bl 0xafbd0
a8da4: bl 0xafdc8
a8da8: cmp x0, #0x3ff
a8db0: mov w0, #0x800                             ; 2048
a8db4: bl 0x57e4                                  ; 分配 2048 字节
a8dc4: bl 0xaf9bc
a8dcc: ldr x8, [sp]
a8dd0: cmp x8, #0x400                             ; 长度必须 1024
a8de4: mov w3, #0x800
a8dec: bl 0x15950                                 ; RSA 验证（内部再调 0x15070）
```

- 分配 2048 字节、比较长度 0x400，符合 **RSA-2048 + 1024 字节数据** 的签名校验形态。
- `0x15950` 内部调用 `0x15070`，并把 5 个参数（key/data/hash/sig/len）原样传入，是标准的 RSA 验签包装。
- 函数开头 `adrp x0, 0xc9000; add x0, x0, #0xdba` 指向 UTF-16 字符串 **`sec`**（0xc9dba 处字节 `73 00 65 00 63 00`），即鉴权数据来自名为 “sec” 的安全状态/分区。
- 函数返回 `w0 = w20`（0xa8f2c），`w20` 是验签结果：0 表示通过，非 0 表示失败。
- ABL 中存在字符串 `hedgehog` 与 `chocolate`：前者是 vivo 解锁公钥名，后者是 EDL 公钥名（与 5.10 研究一致）。
- 还有 `fastboot check Signature fail...`、`fastboot unlock sigdata size error...`、`vivo_bsp unlock_vivo`，说明官方解锁走的是**服务端签名 token**。

**结论**：unlock auth 是 vivo 用私钥签名的数据，ABL 用内置公钥（hedgehog）验签。仅改 devinfo 两字节无法生成合法签名，因此 6.1 上 devinfo 路线不可行。

## 4. 下一步分析

1. 定位 `w21` 的具体来源函数（0x783d4 所在函数、0xa8d60、`check_device_unlock_auth`），确认它读的是哪个分区/持久值、是否调用签名校验。
2. 分析 `androidboot.device.authstate=` 的取值与内核/用户态如何使用它（可能影响指纹、支付、降级等）。
3. 用户态检测：扫描 `system`/`vendor` 中读取 `ro.boot.flash.locked`、`ro.boot.verifiedbootstate`、`androidboot.device.authstate` 的二进制/服务。
4. 若鉴权确认为 TEE/签名保护，则 devinfo 路线在 6.1 上判死。转向“不碰 bootloader”的路线是本文件形成时记录的历史备选建议；它不符合当前最终目标，现行目标定义见 `docs/00-charter.md`。

## 5. 复现命令

```bash
# 设备端：root 进程内导出（exp99491 的 E 分支调用 dump_dev_partitions）
/data/local/tmp/exp99491 --profile ./cve99491.profile
# 导出到 /data/local/tmp/vivo_dump，再 adb pull
```
