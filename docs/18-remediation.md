# 18 · 修补建议（面向厂商 / 平台）

> 基于本次对 vivo X Fold3 Pro（PD2337B，SM8650，OS4 14.0.18.7，6.1.57）的静态逆向与受控实验。
> 目标不是提供绕过方法，而是把已观察到的弱点转化为可执行的修复项。

## 1. 熔丝策略（最高优先级）

**问题**：`CP_INV_NONINV_DEBUG_FUSE` 若未烧断，会同时影响 VerifiedBootDxe 的解锁状态来源与 uefisecapp 的变量后端选择（devinfo / uefivarstore，而非 RPMB）。

**建议**：

1. 出厂/售后流程强制校验该熔丝为“已烧断”状态；未烧断的设备不得进入量产/发货。
2. 若因维修/工程需要保留未烧断状态，应在安全启动链中显式标记为“工程态”，并：
   - 禁止该状态下的持久化启动项修改；
   - 禁止以 devinfo/uefivarstore 作为安全决策的唯一来源；
   - 在 OTA/恢复时重新校验并记录。
3. 提供可审计的熔丝状态查询接口（仅厂商/售后可见），避免“靠行为推断熔丝状态”。

## 2. VerifiedBootDxe / 启动状态一致性

**问题**：ABL 在解锁状态下从 devinfo 读取状态；仅凭 devinfo 标志即可进入“已解锁”分支。虽然 6.1 增加了 RSA auth 检查，但该检查位于 LinuxLoader 路径，可被“不启动 LinuxLoader”的链（Preload/BDS）绕开。

**建议**：

1. 解锁状态必须由**签名 token + 安全存储（RPMB/TEE）**共同决定，devinfo 只作为缓存/提示，不能单独作为信任源。
2. 在**加载任何 EFI 之前**（包括 BDS、Preload、自定义 boot option）校验启动策略：
   - 锁定态：只允许加载白名单/签名镜像；
   - 解锁态：仍需校验 token 与安全状态一致。
3. 将 `device is unlock,do not allow boot!` 的判定前移到“启动管理器选择 boot option”之前，而不是只在 LinuxLoader 内。
4. 对 `androidboot.device.authstate` 的消费方做一致性校验，避免只改 cmdline 即可影响用户态安全策略。

## 3. uefisecapp / UEFI 变量库

**问题**：uefivarstore 可被 root 直接改写；变量后端在熔丝未烧断时从分区读取，缺少对“变量库来源”的强认证。

**建议**：

1. 对 uefivarstore 的读写增加完整性/来源校验（签名或 TEE 绑定的密钥），至少校验“变量库由本机安全环境生成”。
2. 锁定态下禁止通过变量库新增/修改指向未认证 EFI 的 `Boot####`/`BootNext`；或要求 boot option 目标通过签名校验。
3. 明确变量后端的优先级与回退策略：RPMB 不可用时不应静默降级到可写分区；降级需记录安全事件并限制功能。
4. 对 `VarstoreHackFlags` 类调试开关做生产禁用/签名保护。

## 4. efisp / Preload 加载路径

**问题**：第三方研究显示存在“从 efisp/qmcs 加载 Preload/BDS”的链；本机虽未发现 efisp 字符串，但应作为通用风险处理。

**建议**：

1. 移除或严格限制“从可写分区加载 EFI 并执行”的路径；如必须保留，要求签名 + 版本白名单 + 防回滚。
2. 对 `qmcs`/`persist/efisp` 等分区的内容做启动时完整性校验；非空/异常内容应拒绝加载并记录。
3. 禁止自定义 BDS 在锁定态下替换/绕过厂商 LinuxLoader。

## 5. Fastboot 与回退通道

**观察**：锁态下 `flash`/`erase` 已被拒绝（`Flashing is not allowed in Lock State`），这是正确方向。

**建议**：

1. 保持并扩大锁态限制：变量库、qmcs、persist 等分区在锁态下不可写；`erase` 同样拒绝。
2. 对 `fastboot getvar` 暴露的分区信息做最小化，避免辅助攻击者定位可写面。
3. 提供受控的“恢复模式”入口，确保用户可在不依赖 Android 的情况下恢复变量库（当前只能靠系统内 root，属于风险）。

## 6. 解锁 token 与售后流程

**观察**：6.1 的 unlock auth 使用 RSA-2048（`hedgehog`）对 `sec` 数据验签，方向正确。

**建议**：

1. 将 token 与设备唯一标识（emmcid/序列号）绑定，并限制签发频率与用途。
2. 解锁 token 的校验应覆盖所有启动路径（含 Preload/BDS），不能只在 LinuxLoader 内。
3. 售后解锁流程应记录审计日志，并确保解锁后仍受 anti-rollback 与安全启动策略约束。

## 7. 测试与审计建议

1. 出厂前对每台设备执行：
   - 熔丝状态检查；
   - 锁定态启动项篡改测试（BootNext/Boot####）；
   - uefivarstore 写入后是否被 UEFI 读取的行为测试；
   - 自定义 EFI 加载路径的负向测试。
2. 对 ABL/UEFI 的字符串与行为做红队审计：重点检查“可写分区 → EFI 加载”的链路。
3. 对 `devinfo` 的未使用字节（如 `0xca0`）建立文档与兼容性约束，避免未来被用作隐藏开关。

## 8. 用户侧建议（非修补）

- 不要在锁态下尝试修改 `devinfo`/`uefivarstore`：前者会触发鉴权拒绝，后者可能完全无效。
- 任何分区写入前先做完整备份，并确认设备仍能进入 Android（临时 root 是唯一可靠回退）。
- 本机无公开 9008 救砖路径，fastboot 锁态也不是回退通道。
