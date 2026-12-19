# vivo X Fold3 Pro 持久化 root 路线研究（结论：当前不可行，已归档）

> 项目代号：`xfold3-pro-bootloader-vuln-research`
> 目标设备：vivo X Fold3 Pro（PD2337B / V2337A，SM8650）
> 研究性质：**自有设备上的授权安全研究**；本仓库只记录调查、复现过程与修补建议，不提供面向第三方设备的一键解锁工具。
> **最终结论（2026-12-19）**：经 orange 解锁、ABL/UEFI 签名链、AVB/custom-key（yellow）、userspace dm-verity、oem/vgc legacy vverify 等全路线核查，**在 vivo X Fold3 Pro（OS7 17.3.9.2）上未找到可跨正常重启保持的 root 路径，判定当前不可行**；项目研究阶段结束、资料归档公开。完整回顾与阻碍点见 [`docs/58`](docs/58-persistent-root-route-retrospective.md)。

## 状态

- **当前（2026-12-19，项目归档）**：工作系统为 **OriginOS 7 `17.3.9.2`**（Android 17，内核 6.1.172，slot a，green/locked/enforcing）。产物（`vbmeta_A` / `vbmeta_B` / `init_boot_patched_resigned` / `avb_custom_key.bin`）经 5 个子代理独立复核 + 模拟演练，**离线 AVB 结构/签名/hash 验证全部通过**，手机端哈希一致；但静态复核发现 **OS7 ABL 的 `ValidateVbmetaPublicKey`/`ValidatePartitionPublicKey` 只信任硬编码 OEM 公钥**，devinfo 的 custom key 不参与公钥信任判定（只流向警告屏文案），且 `flags=1 → veritymode=disabled` 被 vivoroot 门控——**Yellow 路线（方案 A/B）会被判不受信任 → 锁态 RED**。后续方向 1（cmdline 注入 `veritymode=disabled`）实测也失败（OS7 解析器只接受 `键=单字符值`）；方向 3 已确认无其它 custom-key 消费路径。**项目判定当前不可行并归档**，详见 [`docs/57`](docs/57-independent-audit-and-dryrun.md)、[`docs/58`](docs/58-persistent-root-route-retrospective.md)。OS4/OS5/OS6 的全部产物已封存到 [`archive/`](archive/README.md)，**仅供比对，不可上机**。
- **历史（2026-12-17）**：最终目标为**实现跨正常重启保持的稳定 root 能力**；当前通过 **Yellow** 路线实现（变更见 [`docs/53`](docs/53-goal-change-20261217.md)）。OS6 离线复审 [`docs/54`](docs/54-yellow-feasibility-recheck.md) 的 ABL 地址已过时，但机制结论在 OS7 上复核后仍成立。售后后严格五步路线见 [`docs/52`](docs/52-post-service-strict-route.md)。下文历史结论按文档时间阅读。
- **devinfo 路线：证伪**。6.1 ABL 在启动决策中增加了 RSA 解锁鉴权，仅改 `devinfo[0x0d]/[0x0e]` 会被 `device is unlock,do not allow boot!` 拒绝并回退 fastboot。
- **efisp / UEFI 变量库路线：结论分开记录**。① `efisp` 在本机 GPT 72 个分区中不存在，该分区依赖路线没有落点；② 旧 `BootNext` 实验的设备路径节点类型写错，原结果不足以完整判定变量库路线，修正后的复测仍待设备回连。
- **`secure` 分区（2026-12-19 OS7 实测）**：不再是全 0（154 个非零字节，始于 0x2420，含 `SLPv1…` 与 `vtrust-guard.vivo.com.cn`），但 unlock2 读取的前 0x400 仍全 0 → 解锁票据不存在；票据为 RSA 签名（`hedgehog` / vivo kalama 证书链），不可伪造。
- **启动链镜像全部带签名**：`abl`/`uefi`/`imagefv` 的哈希段内含 `sha384(FV)` 与 3 张 vivo X.509 证书；UEFI 固件内含 rsa/cert/verify 验签栈。
- **ABL 无 A/B 回退**：配置里 `[ABL]` 只有一条、绑定 `abl_a` 的 type GUID；且 fastboot 由 ABL 实现，写坏 `abl_a` 之后没有 fastboot 兜底（EDL 需签名 firehose）。
- **临时 root（历史记录，需复核）**：CVE-2026-99491（wacom HID UAF）在 OS4 / 6.1.57 上可稳定拿到内核层 uid0（全块设备读写），重启后失效；OS6 上 99491 的 cred oracle 不稳定（曾卡 pipe_write 后重启，见 [`docs/50`](docs/50-os6-custom-key-artifacts-and-baseline.md)），售后恢复后需重新评估，当前不能视为稳定前提。
- **最终目标（2026-12-17 修改）**：实现**跨正常重启保持的稳定 root 能力**。此前先尝试 Bootloader 解锁（orange）路线，判定为当前不可行；**Yellow 路线经 2026-12-19 独立复核判定静态不可行，项目归档**，目前没有已验证的替代路线。临时 root、单次启动或单次验证不构成完成。当前进度见 [`docs/23-progress-and-todo.md`](docs/23-progress-and-todo.md)，严格五步路线见 [`docs/52`](docs/52-post-service-strict-route.md)，旧目标的判定与计划见 [`docs/20-offline-verdict.md`](docs/20-offline-verdict.md) 和 [`docs/21-vuln-hunt-plan.md`](docs/21-vuln-hunt-plan.md)（历史）。
- **设备状态（2026-12-19 归档时）**：设备已售后恢复并运行 OS7 `PD2337B_A_17.3.9.2.W10`、slot a、green/locked/enforcing；临时 root（SukiSU，`su` → `u:r:ksu:s0`）重启后消失、需手动触发。12-19 只做了两次可逆的 `uefivarstore` 方向 1 测试（都已恢复基线 `6e6396a8…`）与只读核对；**未解锁、未回锁、未刷任何分区镜像**。备份见 `device_dump/os7-pre-stage1-20261219/`、`device_dump/os7-pre-dir1-20261219/`。（2026-12-17 历史：送修前 OS6 slot b，custom-key 实验后 RED。）

## 文档地图

| 文档 | 内容 |
|---|---|
| [`docs/00-charter.md`](docs/00-charter.md) | 项目章程：范围、授权、方法、合规与披露 |
| [`docs/01-device-baseline.md`](docs/01-device-baseline.md) | 设备基线 |
| [`docs/02-analysis-plan.md`](docs/02-analysis-plan.md) | 早期分析计划（历史） |
| [`docs/03-package-analysis.md`](docs/03-package-analysis.md) | OS5/OS4 全量包与 ABL 解析 |
| [`docs/05-exploit-99491.md`](docs/05-exploit-99491.md) | 99491 临时 root 路线与参数 |
| [`docs/06-recovery-plan.md`](docs/06-recovery-plan.md) | 恢复方案 |
| [`docs/08-bootloader-detection.md`](docs/08-bootloader-detection.md) | ABL 解锁检测点与 RSA 鉴权 |
| [`docs/09-efisp-exploit-analysis.md`](docs/09-efisp-exploit-analysis.md) | efisp/Preload/BDS 漏洞包分析 |
| [`docs/10-backups-and-linuxloader.md`](docs/10-backups-and-linuxloader.md) | 分区备份与 LinuxLoader 补丁 |
| [`docs/11-efisp-porting-blocker.md`](docs/11-efisp-porting-blocker.md) | efisp 路线的平台阻塞点 |
| [`docs/12-rollback-feasibility.md`](docs/12-rollback-feasibility.md) | 回退能力评估 |
| [`docs/13-harmless-write-test.md`](docs/13-harmless-write-test.md) | uefivarstore 无害写入试验 |
| [`docs/14-bootnext-test-result.md`](docs/14-bootnext-test-result.md) | BootNext/Boot#### 试验失败记录 |
| [`docs/15-session-summary.md`](docs/15-session-summary.md) | 会话摘要（早期版本） |
| [`docs/16-uefi-reverse-findings.md`](docs/16-uefi-reverse-findings.md) | UEFI 解包与 QcomBds 逆向 |
| [`docs/17-full-session-record.md`](docs/17-full-session-record.md) | **完整会话记录：实操、结果、未完成、猜测** |
| [`docs/18-remediation.md`](docs/18-remediation.md) | 修补建议（面向厂商/平台） |
| [`docs/19-local-lab-and-forward-paths.md`](docs/19-local-lab-and-forward-paths.md) | 本地实验资产政策与后续解锁路线（自用） |
| [`docs/20-offline-verdict.md`](docs/20-offline-verdict.md) | **旧目标下的离线判定记录**：持久化 root 路线、证据与结论边界 |
| [`docs/21-vuln-hunt-plan.md`](docs/21-vuln-hunt-plan.md) | **历史研究计划（2026-12-13 前）**：早期持久化 root 路线记录，未按当前 Yellow 路线重排 |
| [`docs/22-qmcs-boot-efi.md`](docs/22-qmcs-boot-efi.md) | 阶段 3 实验记录：BDS 对 EFI 的枚举/执行行为；单独命中不代表 Bootloader 已解锁 |
| [`docs/23-progress-and-todo.md`](docs/23-progress-and-todo.md) | **进度总览与待办**（恢复工作的第一份读物）：事实/候选/待办/纪律 |
| [`docs/24-bootchain-diff-and-unlock-state.md`](docs/24-bootchain-diff-and-unlock-state.md) | OS4/OS5 启动链镜像哈希审计与 `IsAllowUnlock` / 当前锁态 / auth 结果的 ABL 静态对照 |
| [`docs/25-handoff-20261213.md`](docs/25-handoff-20261213.md) | 历史交接快照（2026-12-13）：旧目标时期的成果、验证状态与待办 |
| [`docs/26-os4-lock-state-upstream.md`](docs/26-os4-lock-state-upstream.md) | OS4 ABL 锁态 helper 的状态缓冲、VerifiedBootDxe 与 SecureBoot 状态上游追踪 |
| [`docs/27-os4-frp-record-loader.md`](docs/27-os4-frp-record-loader.md) | OS4 `IsAllowUnlock` 的 `frp` 命名记录查找、变量存储协议与后端边界 |
| [`docs/28-cve-2026-24090-os4-abl-match.md`](docs/28-cve-2026-24090-os4-abl-match.md) | CVE-2026-24090 的 `Is_VERIFIED_BOOT_2` 补丁与 OS4 ABL 函数级比对 |
| [`docs/29-cve-2026-24087-24088-24091-24092-os4-match.md`](docs/29-cve-2026-24087-24088-24091-24092-os4-match.md) | CVE-2026-24085/24087/24088/24091/24092 与 OS4 ABL/UEFI 静态比对 |
| [`docs/30-lenovo-qcom-rpmb-poc-os4-assessment.md`](docs/30-lenovo-qcom-rpmb-poc-os4-assessment.md) | Lenovo Qualcomm RPMB PoC 与 OS4 Keymaster/DeviceInfo 状态路径的本地适用性分析 |
| [`docs/45-alg0-embedded-vbmeta-attempt-failed.md`](docs/45-alg0-embedded-vbmeta-attempt-failed.md) | 持久 root：alg=0 / 自签名内嵌 vbmeta 真机尝试与失败结论 |
| [`docs/46-final-research-report.md`](docs/46-final-research-report.md) | 历史最终研究报告（2026-12-16，旧目标）：路线总表、关键事实、最终判定与整理记录 |
| [`docs/47-summary-no-references.md`](docs/47-summary-no-references.md) | 同 46 的无引用历史版（2026-12-16，旧目标；可直接对外发阅，不含文件名与链接） |
| [`docs/48-custom-key-route-analysis.md`](docs/48-custom-key-route-analysis.md) | OS4 custom-key / yellow 路线离线分析 |
| [`docs/49-os6-readonly-check-and-plan.md`](docs/49-os6-readonly-check-and-plan.md) | OS6 只读检查与离线构造计划 |
| [`docs/50-os6-custom-key-artifacts-and-baseline.md`](docs/50-os6-custom-key-artifacts-and-baseline.md) | OS6 custom-key 产物与基线（注意：boot hash 记录已过期，见 docs/51） |
| [`docs/51-yellow-red-postmortem-avb-audit.md`](docs/51-yellow-red-postmortem-avb-audit.md) | **本次 RED 事后核对**：init_boot hash descriptor nbf=189 未对齐、ABL descriptor 校验拒绝等 |
| [`docs/52-post-service-strict-route.md`](docs/52-post-service-strict-route.md) | **售后恢复后的严格五步路线**：恢复原厂 → 重验静态调用关系 → 密钥持久化 → 最小化 AVB → 最后回锁 |
| [`docs/53-goal-change-20261217.md`](docs/53-goal-change-20261217.md) | **最终目标变更记录（2026-12-17）**：改为跨正常重启稳定 root；orange 判定当前不可行；当前 Yellow 路线 |
| [`docs/54-yellow-feasibility-recheck.md`](docs/54-yellow-feasibility-recheck.md) | **Yellow 可行性离线复审（2026-12-18，OS6 16.2.18.6）**：ABL 二进制逐边核对；读取/校验链路无锁态门；上次 RED=nbf 缺陷；flags 语义与两套构建方案。地址已过时，机制结论在 OS7 复核后仍成立 |
| [`docs/55-os7-baseline-and-yellow-recheck.md`](docs/55-os7-baseline-and-yellow-recheck.md) | **OriginOS 7 基线与 yellow 复核（2026-12-19）**：61 分区 dump、OS7 ABL 地址表、vbmeta 结构比对、方案 A/B 产物、上机顺序 |
| [`docs/56-os7-handoff-stage1.md`](docs/56-os7-handoff-stage1.md) | **OS7 yellow 交接与阶段 1 进行中状态（2026-12-19）**：已完成产物哈希、阶段 1–5 修正版流程（删除解锁态启动验证、回锁统一 lock_vivo、修正 vbmeta_B 链公钥） |
| [`docs/57-independent-audit-and-dryrun.md`](docs/57-independent-audit-and-dryrun.md) | **OS7 yellow 独立复核与离线演练（2026-12-19）**：5 个子代理分别复核产物/构建/流程/ABL/演练；关键结论：校验回调只信任 OEM 公钥 → 路线判死，产物不上机 |
| [`docs/58-persistent-root-route-retrospective.md`](docs/58-persistent-root-route-retrospective.md) | **持久化 root 路线全景与阻碍点复核（2026-12-19）**：orange 解锁→AVB 篡改→yellow 全路线、31 条阻碍点逐条复核、yellow 剩余触达方式（唯一理论出口=ABL 运行时漏洞） |
| [`archive/README.md`](archive/README.md) | **历史参考文件索引**：OS4/OS5/OS6 镜像、dump、构建产物的封存说明与使用规则 |
| [`SECURITY.md`](SECURITY.md) | 漏洞披露与安全研究约定 |

## 范围与合规

- 仅针对**本人持有**的设备开展研究；不针对他人设备、不提供远程解锁服务、不绕过他人设备的访问控制。
- 本项目定位为**自有设备上的安全研究**：最终目标是实现**跨正常重启保持的稳定 root 能力**；经 orange（解锁 Bootloader）与 Yellow（锁定 BL + custom key）全路线复核后，**判定当前不可行、项目于 2026-12-19 归档**（见 `docs/58`）。临时 root、单次启动或只出现 Yellow 警告都不构成完成。
- 公开仓库（本仓库）只保留文档、分析/验证/构建脚本与修补建议；**攻击性文件与写设备/利用类脚本保留在本地实验目录**，不进入版本库、不对外分发（清单见 `SECURITY.md`）。
- 研究过程中产生的所有分区转储、密钥材料、全量包均保留在本地，不进入版本库。
- vivo 已关闭漏洞上报入口，本项目不再按“公开披露”流程组织；但仍不发布可直接用于第三方设备的武器化内容。

## 本地实验资产（不入库）

为“真正解锁并自用”保留的攻击性文件统一放在本地实验目录，已被 `.gitignore` 排除：

| 目录 | 内容 |
|---|---|
| `third_party/hapt-99491/` | 99491 临时 root 源码与自编译二进制（GPL-2.0 上游） |
| `vivo_unlock_NekoYuzu/` | efisp/Preload/BDS 漏洞包解压与源码 |
| `out/` | stock/patched LinuxLoader、测试 EFI、UEFI 解包与反汇编 |
| `device_dump/` | 52 个分区转储与哈希 |
| `rom/` | OS4/OS5 全量包 |
| `logs/` | 运行日志 |

使用规则：仅限本机、本人设备、自用；不推送、不分享、不用于第三方设备；公开文档只引用哈希与结论，不附带这些文件。

## 结论与修补

- 详细证据链见 `docs/08`、`docs/16`、`docs/17`。
- 修补建议见 `docs/18`：包括熔丝策略、VerifiedBootDxe 状态源一致性、uefisecapp 变量库鉴权、efisp/Preload 加载路径移除、unlock token 绑定等。

## 许可证

AGPL-3.0（见 `LICENSE`）；第三方组件按其原许可证执行（见 `docs/17` 与各目录说明）。
