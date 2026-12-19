# 31 · 2026-12-14 只读临时提权与启动链转储

> 本次设备侧操作只读取分区；没有写入 `devinfo`、`misc`、`qmcs`、
> `uefivarstore` 或任何其他块设备。为避免复用仓库中带有 KSU/写入逻辑的
> 旧二进制，临时编译了一个 `--dump-only` 变体。

## 1. 设备基线

| 项 | 实际值 |
|---|---|
| ADB serial | `<serial>` |
| model | `V2337A` / `PD2337` |
| build | `PD2337_A_14.0.18.7.W10.V000L1` |
| kernel | `6.1.57-android14-11-maybe-dirty` |
| slot | `_a` |
| `ro.boot.flash.locked` | `1` |
| verified boot | `green` |
| vbmeta device state | `locked` |
| ADB identity | `uid=2000(shell)`，属于 `uhid` 组 |
| `/dev/uhid` | 存在 |
| Wacom sysfs | `/sys/bus/hid/drivers/wacom` 存在 |

完整只读基线：`logs/device-baseline-20261214.txt`。

## 2. 运行前置

使用已有 `exppoke` 和 OS4 profile：

```text
profile=.../cve99491.profile
worker_link=0xffffffc008c1a7a4
kaslr_idx=2288
dev_vals=1536
cred_req=184
```

按 `docs/05-exploit-99491.md` 执行了：

1. `--poke-zero-offset 0x244a5c0`
2. `--poke-zero-offset 0x22c31e7`，连续 3 次

四次返回 `poke-zero rc=0`，随后 `getenforce` 为 `Permissive`。

## 3. 只读变体

源文件：`third_party/hapt-99491/src/exp99491-readonly.c`

变体特性：

- 保留 Wacom OOB/KASLR 泄漏、trace cred 定位和 euid oracle；
- `--dump-only` 在 euid oracle 命中后仅执行：
  - `/dev/sde` 前 1 MiB 读取；
  - 启动链及状态分区的 `O_RDONLY` 转储；
  - 不执行 capability 覆写；
  - 不加载内核模块；
  - 不包含块设备写入函数；
- 输出目录使用唯一名称，避免覆盖既有 `vivo_dump`。

编译器：Android NDK `27.3.13750724`  
产物：`out/exp99491-readonly`  
SHA-256：`05DAD3B1A60B711F6C96BD848255AF2385C47FA4A5CA14EB462076B1BC5D0AC4`

## 4. 设备侧结果

预检 KASLR 泄漏成功：

```text
worker.func = 0xffffffee9181a7a4
slide       = 0x2e88c00000
```

只读运行成功：

```text
trace pairs=8 pidhit=2315 reqhit=27 sitehit=2315 npts=2
live cred 0xffffff8812d94e40 via euid oracle
dump child exited status=0
EXIT=0
```

转储索引以 `DONE` 结束，共 60 个分区镜像；本地目录总量约 2.19 GB：

```text
device_dump/readonly-20261214-1/
```

包含：

- `gpt_sde-20261214-1.bin`
- `vivo_dump-20261214-1/index.txt`
- A/B 启动链镜像、`devinfo`、`secure`、`secdata`、`qmcs`、
  `uefivarstore`、`persist`、`misc` 等
- `logs/readonly-dump-sha256-20261214.txt`

## 5. 关键证据

### 5.1 `devinfo`

- 长度：4096 B
- magic：`ANDROID-BOOT!`
- `0x0d=00`
- `0x0e=00`
- `0x0f=01`
- `0x90=00`
- `0xca0=01`
- SHA-256 与已有 `device_dump/devinfo.img` 一致：
  `029EE32D6DC4C877BE2205EA42CC002CC6378E6B7519C9C33CC9C11EE88FDC9B`

变体内的 shell `exec` 诊断脚本以 real/effective uid 2000 运行，
因此 `glk-result` 的直接读取失败；可信的 devinfo 证据来自同一 uid0
子进程中的 `vivo_dump/devinfo.img`。

### 5.2 启动链镜像

与已有 `device_dump/` 对照的 58 个同名镜像中，54 个 SHA-256 完全一致。
`abl/xbl/uefi/tz/hyp/keymaster/boot/recovery/vbmeta/secure` 等关键对象
均一致。

不同的 4 项：

| 分区 | 现象 |
|---|---|
| `misc` | 当前开头为 ASCII `bootonce-bootloader`；旧镜像开头为零 |
| `persist` | 大量运行时数据差异 |
| `qmcs` | 当前为 FAT16 `MSDOS5.0`，与旧转储/测试镜像不同 |
| `uefivarstore` | 当前含额外变量记录；与旧 `testvar/afterwrite/bootnext` 产物不同 |

这些差异是在本次只读运行之前已经存在；本次变体没有块设备写路径。

### 5.3 `secure`

当前转储逐字节统计非零数为 `0`，与离线结论一致。

### 5.4 `frp`

当前 `/dev/block/by-name/frp -> /dev/block/sda5` 存在，但只读转储索引仍为
`frp MISSING`。原因是该节点为 `system:system`、`0600`，dump-only 只取得
euid=0、没有补充 capability，不能把“存在 symlink”当作已经读到 FRP 内容。

## 6. 当前运行状态

- 本次 `dump-only` 子进程已正常退出，临时 euid=0 不再存在；
- 按要求没有恢复 SELinux，设备当前保持 `Permissive`；
- `su`/KernelSU 没有建立，不能把本次结果标记为持久 root；
- `misc` 当前存在 `bootonce-bootloader` 标记，后续在分析前不应随意重启；
- 未执行任何分区写入。

## 7. 判定

**verified：**

1. 当前 OS4/6.1.57 profile 可重新完成 KASLR 泄漏；
2. 当前设备可完成 live cred euid oracle；
3. 可在不写块设备的前提下转储启动链和状态分区；
4. `devinfo`、`secure`、GPT 和大部分启动链镜像与既有证据一致。

**unverified：**

1. `frp` 记录的运行时后端和内容；
2. `uefivarstore` 当前附加记录的业务语义；
3. 任何跨重启解锁效果；
4. 持久化 root。
