# 15 · 本次折腾总结（vivo X Fold3 Pro / PD2337B）

> 注：本文是早期摘要；更完整的实操、未完成事项与猜测见 `docs/17-full-session-record.md`。
> **勘误（2026-12-13）**：本文对 `BootNext` 的旧结论已被后续设备路径检查降级。测试 EFI 的 HardDrive 设备路径节点类型错误；“未执行”不能证明 stock BDS 不读取该变量或变量后端不是 `uefivarstore`。以 `docs/14`、`docs/16`、`docs/23` 的修订说明为准。

> 2026-11-30 · 从「沿用 X Fold2 devinfo 解锁」到「efisp/GBL 路线验证失败」的完整记录
> 设备：vivo X Fold3 Pro（PD2337B / V2337A，SM8650 pineapple），当前 OriginOS 4 `PD2337_A_14.0.18.7.W10.V000L1`，内核 `6.1.57-android14-11-maybe-dirty`

## 1. 时间线（一天内）

| 阶段 | 做了什么 | 结果 |
|---|---|---|
| ① devinfo 解锁 | 99491 提权后写 `devinfo[0x0d]=0x01`、`[0x0e]=0x01` | 重启只进 fastboot（`unlocked: yes`），系统/recovery 都起不来 |
| ② 抢救 | 刷回原始 devinfo、重刷 boot 链、`fastboot -w/format`、recovery | 一度卡第一屏过热；最终进入官方修复模式 |
| ③ 恢复 | 官方修复模式刷 OS5 `15.1.19.1` → vivo 降级工具刷 OS4 `14.0.18.7` | 设备恢复，数据清空 |
| ④ 重新提权 | 99491 链路在 OS4 重跑：SELinux permissive、vr 探针中和、euid oracle | 稳定拿到 uid0 |
| ⑤ 分区取证 | uid0 进程内直接读块设备，导出 52 个分区（约 2.0 GB） | 含 `devinfo/uefivarstore/qmcs/persist/abl/uefisecapp` |
| ⑥ ABL 逆向 | 解析 `abl_a`、定位启动决策与鉴权函数 | 发现 6.1 新增 RSA 解锁鉴权，devinfo 两字节路线判死 |
| ⑦ efisp 漏洞研究 | 分析 `vivo_unlock_NekoYuzu.zip`（Preload/BDS/LinuxLoader） | 原理成立，但包是 SM8975/PD2606 + canoe，无法直接用于 SM8650 |
| ⑧ 回退评估 | 实测 fastboot 锁态写 uefivarstore | 被拒：`Flashing is not allowed in Lock State` |
| ⑨ 无害写入 | 往 uefivarstore 加 `TestVar=HELLO`，重启校验 | 成功写入并持久化，系统正常 |
| ⑩ BootNext 试验 | 自建测试 EFI 放 qmcs + 写 `Boot0001`/`BootNext` | 旧记录为测试 EFI 未执行、BootNext 未变化；设备路径节点类型错误，变量后端结论未定 |

## 2. 关键技术结论

### 2.1 devinfo 路线（失败）

- 6.1 的 ABL 不只读 `devinfo[0x0d]/[0x0e]`，还会做解锁鉴权：
  - `0xa8d60` 读取 UTF-16 字符串 `sec`，分配 2048 B，要求数据长度 `0x400`；
  - 调用 `0x15950 → 0x15070` 做 RSA 验签，公钥名 `hedgehog`；
  - 鉴权失败且 devinfo 显示已解锁 → `0x785a8` 打印 `device is unlock,do not allow boot!`，回退 fastboot。
- 结论：**devinfo 两字节解锁在 6.1 上不可行**，必须有 vivo 私钥签名的 unlock token。

### 2.2 99491 临时 root（可用）

- `/dev/uhid` + wacom 兄弟设备 UAF → 伪造 `input_dev` → 8 字节写原语。
- 需要：SELinux permissive（poke `selinux_state`）、卸掉 vr.ko 的 sys_exit 探针（poke `__tracepoint_sys_exit.funcs`）、euid oracle 命中 cred。
- profile 与步骤已固化在 `docs/05-exploit-99491.md`。

### 2.3 efisp / GBL 路线（本机不可行）

- 漏洞原理：`CP_INV_NONINV_DEBUG_FUSE` 未烧断 → VerifiedBootDxe 从 devinfo 读解锁状态；uefisecapp 从 `uefivarstore` 读 UEFI 变量而不是 RPMB。
- 工具包：Preload（关 PMIC watchdog、建 Boot####、设 BootNext）→ 自定义 BDS（扫描分区加载 LinuxLoader）→ patched LinuxLoader。
- 引用包 **只适用 SM8975/PD2606（iQOO 16）与 canoe（SM8750）**；gbl_root_canoe 仓库也只支持 SM8845/SM8850，没有 pineapple 平台包。
- 本机 ABL/XBL/UEFI 中未发现 `efisp`/GBL 加载器的直接标记或对应加载落点；UEFI 中虽有 `mPreloadRamPartitionTableEntryCount` 一类内存表字段，但它不是 `Preload.efi` 链路证据。
- **更根本的阻塞（2026-12-02 复核）：本机 72 个 GPT 分区里没有 `efisp` 分区**（`out/gpt_sde.bin` 与 52 分区转储清单互相印证），这条链在本机没有落点，不是"移植工作量"问题。
- 旧实验观察：写 `Boot0001` + `BootNext` 后设备正常启动，测试 EFI 未执行且 `BootNext` 仍存在；因设备路径节点类型错误，不能据此断言 stock BDS 不读 `uefivarstore` 的启动变量。
- 结论：**直接 Boot#### → patched LinuxLoader 在本机不成立**；继续需要 patched ABL 或厂商 GBL 漏洞。

### 2.4 可写性与回退边界（实测）

- `uefivarstore`：uid0 进程内可直接写，未知变量不影响启动；`varstore_fs.py` 打包/CRC 可靠。
- `qmcs`：FAT 分区，可整分区重写；stock 启动不读它。
- 锁态 fastboot：`flash`/`erase` 被拒（`Flashing is not allowed in Lock State`），**不能作为回退手段**。
- 唯一可靠回退：Android 能启动 → 临时 root → 用备份 dd 回去。

## 3. 当前设备状态

- OS4 正常启动，devinfo 锁定（`0x0d=00 / 0x0e=00`）。
- `qmcs`：含 `TEST.EFI` 的 FAT16（无害残留）。
- `uefivarstore`：含 `TestVar`、`Boot0001`、`BootNext`（均未被使用，无害）。
- SELinux 当前 Enforcing；vr 探针重启后恢复。
- **没有不可逆修改**；所有原始分区备份在 `device_dump/`。

## 4. 资产清单

| 资产 | 位置 |
|---|---|
| 设备基线 | `docs/01-device-baseline.md` |
| 99491 提权路线 | `docs/05-exploit-99491.md`、`out/profile-pd2337-6.1.57.txt` |
| 恢复方案 | `docs/06-recovery-plan.md` |
| ABL 检测点分析 | `docs/08-bootloader-detection.md` |
| efisp 漏洞分析 | `docs/09-efisp-exploit-analysis.md` |
| 备份与 LinuxLoader 补丁 | `docs/10-backups-and-linuxloader.md` |
| efisp 移植阻塞点 | `docs/11-efisp-porting-blocker.md` |
| 回退能力评估 | `docs/12-rollback-feasibility.md` |
| 无害写入试验 | `docs/13-harmless-write-test.md` |
| BootNext 试验结果 | `docs/14-bootnext-test-result.md` |
| 分区备份（52 个，~2 GB） | `device_dump/` |
| Stock LinuxLoader | `out/LinuxLoader_pd2337_stock.efi` |
| 鉴权绕过补丁 | `out/LinuxLoader_pd2337_norv.efi` |
| 测试 EFI 工程 | `out/uefi_test/`（test.c/test.efi/qmcs_new.img） |
| 漏洞包解压 | `vivo_unlock_NekoYuzu/` |
| gbl_root_canoe 源码 | `third_party/gbl_root_canoe/` |

## 5. 经验教训

1. **vivo 6.1 的 devinfo 不再是 5.10 的“两字节解锁”**：鉴权 token 是 RSA 签名的 `sec` 数据，改标志只会在启动决策里被拒。
2. **fastboot 锁态几乎什么都不能写**：不要把它当救援通道；回退只能靠 Android 启动后的临时 root。
3. **uefivarstore 可写，但其运行期变量可见性未决**：能写 ≠ 能影响启动；旧实验不能证明 BDS 不读 `Boot####`/`BootNext`。
4. **efisp/GBL 依赖平台支持**：工具包与 gbl_root_canoe 都不支持 SM8650；网上的“可以”不能跨平台照搬。
5. **写分区前必须先能证明回退**：这次因为 Android 始终能启动才没有变砖。

## 6. 如果以后还要继续

- 方向 A：拿到 pineapple（SM8650）的 Qualcomm EDK2 平台包，移植 BDS/GBL（工作量大）。
- 方向 B：找 patched ABL（带 GBL 加载器）并解决锁态刷入问题（需要另一条漏洞）。
- 方向 C：放弃 bootloader，走临时 root + 用户态模块（最现实）。
- 方向 D：等 vivo 后续固件/新漏洞，保留现有备份与文档。
