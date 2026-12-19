# 11 · efisp 路线推进状态与阻塞点

> 2026-11-30 18:45 · 无人值守执行，已停在「任何设备写入之前」

## 1. 已完成（离线，全部可回滚）

| 项 | 状态 |
|---|---|
| 关键分区备份 | `devinfo / uefivarstore / qmcs / persist / abl_a / uefisecapp_a` 已 dump 并记录 SHA256（docs/10） |
| uefivarstore 解析 | `varstore_fs.py selftest` 返回 EQUIVALENT；可解包/打包，含真实 UEFI 变量 |
| qmcs 检查 | FAT 分区、当前 0 文件、30 MB |
| Stock LinuxLoader 提取 | `out/LinuxLoader_pd2337_stock.efi`（1,011,712 B，sha256 `aae2382c…`） |
| 鉴权绕过补丁 | `0xa8d60` → `mov w0,wzr; ret`；`out/LinuxLoader_pd2337_norv.efi`（sha256 `3d467485…`），反汇编已验证 |
| 漏洞包分析 | `docs/09`：Preload/BDS/LinuxLoader 机制、平台信息、风险 |

## 2. 阻塞点（明确阻止继续）

### 2.1 gbl_root_canoe 只支持 SM8845 / SM8850

- 仓库 Wiki 原文：`本项目只适用于 8gen5(SM8845)/8elite5(SM8850)`（`wiki/docs/zh/intro.md`）。
- 仓库内 BDS 的构建方式（`submodules/uefi/Makefile`）：编译 `LinuxLoader.efi` 后复制为 `BDS.efi`；平台配置来自 Qualcomm EDK2 平台包，仓库中只有 canoe（SM8850）相关配置。
- 子模块中不存在 pineapple（SM8650）平台包；没有可用的 SM8650 DSC/PCD 配置。

### 2.2 漏洞包二进制与我们的 SoC 不匹配

- `LinuxLoader.efi`：构建路径 `SM8975/PD2606`（iQOO 16），含 `SM8975` 字符串。
- `BDS.efi`：canoe/SM8750 构建。
- 本机：SM8650（pineapple）/ PD2337。

### 2.3 缺一个 SM8650 可用的「加载器」

- 自定义 BDS 负责扫描分区并加载 patched LinuxLoader；没有 SM8650 版 BDS，就无法按原链复现。
- 备选思路：直接用 stock BDS 的 `Boot####` 指向 patched LinuxLoader（跳过 Preload/BDS）。但 stock BDS 位于 `uefi.img`（XBL），是否接受 qmcs 上的任意 EFI 启动项尚未验证；且该验证必须写 `uefivarstore`/`qmcs`，已越过“刷机前”边界。

## 3. 可选的下一步（都需要用户决策）

### 选项 A：移植 BDS 到 SM8650（工作量大）

- 需要骁龙 8 Gen 3（pineapple）的 Qualcomm EDK2 平台包（PCD/DSC/PMIC/存储配置），公开渠道未找到。
- 或从本机 `uefi.img`/XBL 反向出平台配置，再与 gbl_root_canoe 的 BDS 合并。
- 风险：即使编译成功，GBL 漏洞是否存在于本机 ABL 仍需验证（NekoYuzu 的包没有提供 GBL patch 工具，说明它依赖另一条加载路径）。

### 选项 B：直接 Boot#### → patched LinuxLoader（更轻，但需写设备验证）

- 前提：stock BDS 能解析 qmcs 上的 EFI 并执行；需要构造 UEFI 设备路径与 `EFI_LOAD_OPTION` 写入 `uefivarstore`。
- 需要写 `uefivarstore` 与 `qmcs`，属于“刷机”范畴；按当前约定停在这里。

### 选项 C：放弃 efisp 路线

- 设备保持 OS4 可启动、devinfo 锁定；回到临时 root / 用户态方案。

## 4. 当前设备状态

- OS4 `PD2337_A_14.0.18.7` 正常启动，devinfo 锁定（0x0d/0x0e=00）。
- SELinux Permissive、vr 探针已卸（均为运行期，重启恢复）。
- **未写入任何分区**；所有产物都在 PC 侧。

## 5. 结论

原链在本机被「缺少 SM8650 版 BDS/GBL 加载器」卡住；这不是操作问题，而是平台支持缺失。继续需要用户决定：投入平台移植（A）、接受写设备验证直接启动项（B），或放弃（C）。
