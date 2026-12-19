# 19 · 本地实验资产与早期解锁路线记录

> 2026-12-02 · 本文记录当时的路线讨论与资产清单。2026-12-13 起的最终目标为绕过 Bootloader 解锁鉴权并验证解锁状态跨正常重启保持（见 `docs/00-charter.md`）；本文的旧路线与“接受临时 root”不构成当前验收标准。

## 1. 本地实验目录（不入库）

| 目录 | 内容 | 用途 |
|---|---|---|
| `third_party/hapt-99491/` | 99491 临时 root 源码与自编译二进制（GPL-2.0） | 取得 uid0、分区读写 |
| `vivo_unlock_NekoYuzu/` | efisp/Preload/BDS 漏洞包解压与源码 | 研究 efisp 链路 |
| `out/` | stock/patched LinuxLoader、测试 EFI、UEFI 解包、反汇编 | 逆向与补丁 |
| `device_dump/` | 52 个分区转储与哈希 | 回退与对照 |
| `rom/` | OS4/OS5 全量包 | 恢复/降级 |
| `logs/` | 运行日志 | 证据 |

规则：仅本机、本人设备、自用；不推送、不分享、不用于第三方设备。`.gitignore` 已排除这些目录。

## 2. 已确认不可行的路线

1. **devinfo 两字节解锁**：6.1 ABL 的 `0xa8d60` 做 RSA 鉴权，改 `0x0d/0x0e` 会被 `device is unlock,do not allow boot!` 拒绝。
2. **efisp/uefivarstore 原链**：本机没有 `efisp` 分区，相关依赖链无该分区落点；旧 `BootNext` 实验的设备路径存在缺陷，变量后端是否为 `uefivarstore` 尚待修正复测（见 `docs/14`、`docs/16`、`docs/23`）。第三方包为 SM8975/PD2606。
3. **fastboot 锁态回退**：`flash uefivarstore` 被拒绝（`Flashing is not allowed in Lock State`）。
4. **`efisp` 分区根本不存在**（2026-12-02 复核）：GPT 72 项里没有该分区，NekoYuzu 那条链在本机没有落点。
5. **`secure` 分区逐字节全 0**（10,485,760 B）：解锁票据不存在，且票据为 RSA 签名（`hedgehog` / vivo kalama 证书链），不可伪造。
6. **启动链镜像全部带签名**：`abl.img`/`uefi.img`/`imagefv.img` 的哈希段（ph2，flags 0x2000000）内含 `sha384(FV)` 与 3 张 vivo X.509 证书（`vivo kalama Root CA` → `Attestation CA` → `vivo`），UEFI 固件内含 rsa/cert/verify 栈；ABL 无哈希钉扎但证书链说明它走标准验签。
7. **ABL 无 A/B 回退**：配置中 `[ABL]` 只有一条、绑定 `abl_a` 的 type GUID；且 fastboot 由 ABL 实现，写坏 `abl_a` 后连 fastboot 都没有。
8. **旧目标下的归纳**：当时记录为继续找漏洞（见 [docs/21](21-vuln-hunt-plan.md)）或接受临时 root；后者现已明确不是项目目标。

## 3. 仍可探索的路线（按可行性排序）

### 路线 A：从 Android root 直接写 ABL 分区（绕过 fastboot 锁态）

- **思路**：临时 root 下 `open("/dev/block/by-name/abl_a", O_RDWR)`，把 patched ABL/LinuxLoader 写入；重启由 XBL 加载。
- **关键未知**：
  - Android 内核是否允许对 `abl` 块设备写入（可能被 SELinux/分区只读属性拦截）；
  - XBL 是否对 ABL 做 AVB 校验（若校验，patched ABL 会被拒绝，甚至回退 fastboot）；
  - A/B 槽与回滚索引是否允许。
- **风险**：高（写坏 ABL 可能无法启动；无 9008）。
- **下一步（只读/离线）**：
  1. 检查 `abl_a` 的挂载/权限属性、SELinux 上下文；
  2. 在 ABL PE 中定位 AVB 校验入口，判断 XBL 是否校验 ABL；
  3. 对比 OS4 不同版本的 ABL，确认鉴权是否自某个版本引入。

### 路线 B：降级到没有 6.1 鉴权的 ABL

- **思路**：若更早的 OS4/OS3 ABL 没有 `0xa8d60` 鉴权，理论上可只降级 ABL（不动系统）。
- **障碍**：官方降级工具刷的是全量包；单独刷 ABL 需要写通道；XBL 的 anti-rollback/rollback index 可能拒绝旧 ABL。
- **下一步（离线）**：收集 PD2337B 各 OS4 版本的 abl.img，比较 `0xa8d60`/`hedgehog` 是否出现；确认 rollback index。

### 路线 C：patch uefisecapp / 强制 uefivarstore 后端

- **思路**：修改 `uefisecapp` 的 `GetVarstoreHackFlags`/`qsee_is_sw_fuse_blown` 逻辑，让变量后端回到 uefivarstore。
- **障碍**：`uefisecapp` 由安全环境加载，可能校验签名；写分区同样需要通道；改动安全应用风险极高。
- **下一步（离线）**：先逆向 `uefisecapp_a.img`，确认后端选择与熔丝位；再评估是否可 patch。

### 路线 D：TEE/Keymaster 层

- **思路**：攻击 TEE/Keymaster 以写入 unlock auth 或改变安全状态。
- **障碍**：需要 TEE 漏洞；公开资料极少；风险极高。
- **建议**：仅在获得可靠漏洞情报后考虑。

### 路线 E：EDL/9008

- 需要签名 firehose；公开不可得。**不作为可行路线**。

### 路线 F：第三方付费解锁

- 存在“远程解锁/拆机解锁”服务，但来源与合法性不可核实，且需要交出设备/账号；**不推荐**。

## 4. 建议的下一步（仍以离线为主）

1. **路线 A 的只读前置**：检查 `abl_a` 的可写性/属性；在 ABL 中定位 XBL 校验逻辑；确认写入 ABL 是否会触发 AVB。
2. **路线 B 的版本对比**：收集 OS4 历史包的 `abl.img`，对比鉴权函数是否一直存在。
3. **路线 C 的熔丝判断**：完成 `uefisecapp` 的 `qsee_is_sw_fuse_blown` 逆向，确认本机熔丝状态。
4. 上述任一有突破，再连接设备做一次**带完整备份、可回退**的写入实验。

## 5. 回退与安全底线

- 任何写入前：确认 `device_dump/` 备份完整、Android 仍可启动（临时 root 是唯一可靠回退）。
- 不碰 `xbl`/`tz`/`keymaster` 等安全关键分区。
- 不在没有备份的情况下写 ABL；一旦 ABL 写坏且 XBL 校验失败，可能只能走官方修复模式甚至变砖。
