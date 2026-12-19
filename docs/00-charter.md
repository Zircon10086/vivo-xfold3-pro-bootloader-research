# 00 · 项目章程

**项目名称**：vivo X Fold3 Pro 持久化 root 路线研究（结论：当前不可行，2026-12-19 归档）
**项目代号**：`xfold3-pro-bootloader-vuln-research`
**研究窗口**：2026-11-30 起；2026-12-17 最终目标更新；**2026-12-19 终局判定：当前不可行、研究归档**
**研究对象**：vivo X Fold3 Pro（PD2337B / V2337A，SM8650 "pineapple"）
**研究环境**：售后恢复后为 OriginOS 7 `17.3.9.2`（Android 17 / 内核 6.1.172，slot `_a`，green / locked / enforcing）。OS4/OS5/OS6 证据保留在 `archive/` 作历史参考。

## 1. 最终目标与研究问题

**最终目标（2026-12-17 修改；2026-12-19 判定未达成）**：在本人持有的 X Fold3 Pro 上实现**跨正常重启保持的稳定 root 能力**。经全路线静态复核与实测，**判定当前不可行**，研究阶段结束（`docs/58`）。

- 此前先尝试 Bootloader 解锁（orange）路线；该路线在本机判定为**当前不可行**，不再作为最终目标。相关历史记录见 `docs/46`、`docs/47`（旧目标）。
- 主路线 Yellow（锁定 Bootloader + 自建密钥受信任）已**静态判死**（OS7/OS6 ABL 校验回调只信任硬编码 OEM 公钥、custom key 不参与；`docs/57`）。此前 orange（解锁 Bootloader）也已判定不可行（`docs/53`、`docs/58`）。
- 最低验收：正常重启后 root 仍可用（root shell、KernelSU 管理器/模块按实际方案），不依赖临时 exploit 或每次重新注入；建议连续多次正常重启验证，具体次数由实验计划确定。当前路线预期 `ro.boot.verifiedbootstate=yellow`、`flash.locked=1`，作为交叉证据。
- 临时 root、单次启动、仅出现 Yellow 警告但 root 不可用/重启后丢失，均不构成完成；是否能跨恢复出厂、OTA 或固件版本变化保持，另行验证。

1. OS4 / OS6 ABL 中 custom key 相关函数的真实调用关系与锁态语义是什么？Yellow 能否在锁态实际被接受？
2. 锁态 Yellow + 自建密钥 + 受控 AVB 结构能否形成可跨正常重启保持的稳定 root？
3. 写入/读取/受信公钥表/重启持久的最小验证与恢复门槛是什么？
4. 这些路径对应的厂商修补点是什么？

## 2. 结论摘要

| 问题 | 结论 | 证据 |
|---|---|---|
| Bootloader 解锁（orange） | **判定当前不可行，停止作为最终目标** | `docs/46`、`docs/47`（历史报告）、`docs/53` |
| Yellow / custom-key（稳定 root 路线） | **判定不可行（2026-12-19 归档）**。OS7/OS6 ABL 的 `ValidateVbmetaPublicKey`/`ValidatePartitionPublicKey` 只比较硬编码 OEM 公钥（getter 输出未读）；yellow 状态字节无置位者；`flags` 被 vivoroot 门控 | `docs/55` §3、`docs/57`、`docs/58` |
| 稳定 root | **未达成（最终判定不可行）**。orange 与 yellow 路线均关闭；无已验证替代路线 | `docs/57`、`docs/58` |
| devinfo 两字节解锁 | **不成立**。6.1 ABL 增加了 RSA 解锁鉴权；鉴权失败且 devinfo 显示已解锁时，打印 `device is unlock,do not allow boot!` 并回退 fastboot | `docs/08-bootloader-detection.md`、`docs/17-full-session-record.md` §6 |
| efisp/UEFI 变量库 | **结论需拆分**。本机没有 `efisp` 分区，efisp 分区依赖链无落点；旧 `BootNext` 实验的设备路径节点类型有误，不能据此完整否定变量库路线，修正复测待设备回连 | `docs/09-efisp-exploit-analysis.md`、`docs/14-bootnext-test-result.md`、`docs/16-uefi-reverse-findings.md`、`docs/23-progress-and-todo.md` |
| 临时 root | **可用但易失**。99491 在 OS4/6.1.57 上可稳定取得 uid0；重启失效 | `docs/05-exploit-99491.md`、`docs/17-full-session-record.md` §5 |
| 修补点 | 熔丝策略、VerifiedBootDxe 状态源一致性、uefisecapp 变量库鉴权、efisp/Preload 加载路径、unlock token 绑定 | `docs/18-remediation.md` |

## 3. 授权、边界与合规

- 研究仅在**本人持有**的设备上进行。已有备份和哈希记录不等于设备故障后必然可恢复；当前恢复仍依赖 Android 能正常启动并重新取得 uid0，尚无独立救援通道（见 `docs/23-progress-and-todo.md`）。
- 项目**不提供**面向第三方设备的一键解锁工具、成品镜像或远程服务；公开仓库只保留文档、补丁与最小复现代码。
- **本地实验目录允许保留攻击性文件**（exploit 源码/二进制、patched LinuxLoader、测试 EFI、分区转储、全量包），仅限本机、本人设备、自用；不推送、不分享、不用于第三方设备。相关目录已被 `.gitignore` 排除。
- 公开分支另外排除了若干“利用/写设备类”脚本（`stage.py`、`gen_stage_variant.py`、`run-99491-readonly.ps1`、`raw_fastboot*`、`abl_unlock_payload.py`、`set_gpu_cmdline.py`），它们只在本地 `master` 保留；公开分支只含文档、分析/验证/构建脚本与修补建议（见 `SECURITY.md`）。
- 研究过程涉及设备数据清空（多次恢复/降级），已由设备所有者知情并授权。
- vivo 已关闭漏洞上报入口，本项目不再按“先厂商、后公开”的披露流程组织；定位为私有研究记录，但仍不发布可直接武器化的内容。

## 4. 方法

1. **静态逆向**：全量包解包、ABL/UEFI 解包与反汇编、字符串与交叉引用、签名/鉴权逻辑分析。
2. **动态取证**：临时 root 下直接读块设备、分区哈希、UEFI 变量库解析、受控写入与回读校验。
3. **受控实验**：先无害变量，再一次性的 BootNext；每次写入前保留备份，并明确回退通道。
4. **对照验证**：写入前后哈希、重启前后变量、设备状态（fastboot getvar / sys.boot_completed）。

## 5. 披露与修补

- vivo 漏洞上报入口已关闭，本项目不再执行“先厂商、后公开”的披露流程；研究结论以私有记录为主。
- 若日后出现可用渠道，再补披露时间线；公开发布时仍只保留文档、证据与修补建议，不附带武器化文件。
- 建议厂商修复项见 `docs/18-remediation.md`。

## 5.1 本地攻击性文件保留政策

为研究“跨正常重启保持的稳定 root（当前 Yellow 路线）”的目标，允许在本地实验目录保留研究文件：

| 目录 | 内容 |
|---|---|
| `third_party/hapt-99491/` | 99491 临时 root 源码与自编译二进制（GPL-2.0 上游） |
| `vivo_unlock_NekoYuzu/` | efisp/Preload/BDS 漏洞包解压与源码 |
| `out/` | stock/patched LinuxLoader、测试 EFI、UEFI 解包与反汇编 |
| `device_dump/` | 52 个分区转储与哈希 |
| `rom/` | OS4/OS5 全量包 |
| `logs/` | 运行日志 |

规则：仅限本机、本人设备、自用；不推送、不分享、不用于第三方设备；公开文档只引用哈希与结论。

## 6. 文档地图

见 `README.md` 的文档表；完整实操与未完成事项集中在 `docs/17-full-session-record.md`。
