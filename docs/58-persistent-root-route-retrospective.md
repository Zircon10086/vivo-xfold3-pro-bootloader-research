# 58 · 持久化 root 路线全景与阻碍点复核（2026-12-19）

> 目标（docs/53）：`vivo X Fold3 Pro`（PD2337B / V2337A，序列号 `<serial>`）上实现**跨正常重启保持的稳定 root**。
> 当前设备：OS7 `17.3.9.2`（Android 17 / 内核 6.1.172-android14-11-maybe-dirty）/ slot `_a` / `green / locked / enforcing`；临时 root（用户提供的 SukiSU，需手动触发，重启消失）。
> 本文汇总 2026-12-15～12-19 走过的全部路线与阻碍点，并对每一条做“再次检查”。**本轮只做汇总，设备保持零改动**（uefivarstore 已恢复到 `6e6396a8…` 基线，cmdline 无注入 token）。

> **最终判定（2026-12-19，项目归档）**：结合全部静态与实测证据，在 vivo X Fold3 Pro（OS7 17.3.9.2）上**跨正常重启持久 root 判定为不可行**。orange 与 yellow 两条主线均关闭，无已验证的替代路线；研究阶段结束，资料归档公开。剩余方向（userspace legacy vverify、新漏洞研究）仅作后续参考，不再计划上机实验。

---

## 0. 一页结论

| 路线 | 做法 | 结果 | 决定性阻断 |
|---|---|---|---|
| 解锁 Bootloader（orange） | 写 devinfo `0x0d/0x0e=1` 或 `oem unlock_vivo` 票据 | **不可行** | 6.1 ABL 增加 RSA unlock auth（`secure` 前 0x400 + hedgehog 公钥）；票据缺失且不可伪造；写 devinfo 后 ABL 拒绝启动（OS4/OS6 实测停在 fastboot） |
| 解锁 Bootloader（绕过） | 改 ABL / 改 TZ,hyp / UEFI 变量 / EDL / 漏洞 | **不可行或未证实** | ABL 由 UEFI PILDxe 验签（改后无 fastboot）；TZ/hyp PIL 认证；UEFI 变量在 TEE；EDL 需签名 firehose；历史 `unlock_vivo` 栈溢出已证伪 |
| 无解锁启动链篡改 | 自签/alg=0 vbmeta、oem/vgc legacy vverify | **部分证伪，部分未复核** | 缺 custom key / alg=0 行为与下游拦截；oem 路线 OS4 TestA 启动失败原因未定位，OS6/OS7 未复测 |
| userspace dm-verity 绕过（方向1） | GpuConfiguration 注入 `androidboot.veritymode=disabled` | **已证伪（2026-12-19）** | OS7 ABL 的 cmdline 解析只接受 `key=单字符值`，多 token 被截断；`ro.boot.veritymode` 仍为 `enforcing` |
| **Yellow（锁定 BL + custom key）** | devinfo 写 custom key + custom-key 签名的 vbmeta + 重签 init_boot | **静态判死（2026-12-19）** | 两个公钥校验回调只 compare 硬编码 OEM 公钥；custom key 数据未被读取，`is_trusted` 恒 0 → `PUBLIC_KEY_REJECTED` → RED；yellow 状态字节无置位者；flags 语义被 vivoroot 门控 |

**当前没有任何一条已验证、可上机的持久化 root 路线。**

---

## 1. 路线一：解锁 Bootloader（orange）—— 阻碍点清单

### 1.1 官方/半官方路径

| # | 阻碍点 | 证据 | 状态 |
|---|---|---|---|
| 1 | `fastboot flashing unlock` 被裁；`oem` 解锁命令族不可用 | fastboot 命令表；`flashing get_unlock_ability`=1 但无 unlock 入口 | 已确认 |
| 2 | 5.10 时代“只写 devinfo `0x0d/0x0e=1`”在 6.1 上被 unlock auth 拦住 | OS7 `check_device_unlock_auth 0x3cff8`：读 `secure` 前 0x400 → `0x44b6c` 验签（“unlock2”，内置公钥 hedgehog，表 @`0xd9560`） | 已确认（OS4/OS6 行为；OS7 为静态） |
| 3 | `secure` 无票据 | OS7 `secure.img` 前 0x400 全 0（154 个非零字节只在 0x2420 之后）；无解锁记录 | 已确认 |
| 4 | 写 devinfo `0x0d/0x0e=1` 后重启：ABL 拒绝启动 Android、停在 fastboot | OS4/OS6 实测（“device is unlock,do not allow boot!”）；OS7 该分支只有日志（`0x3d2c8–0x3d2f8`），**是否仍强制拒绝未实测**（见 §5 残余不确定） | 历史实测 / OS7 待复核 |
| 5 | `unlock_vivo` 需要 vivo 私钥签名的 token | 令牌校验 RSA-2048；无法伪造 | 已确认 |

### 1.2 绕过/旁路路径（均未成功）

| # | 旁路 | 结果与阻断 | 状态 |
|---|---|---|---|
| 6 | 改 `abl_a`（patched ABL 绕过鉴权） | UEFI PILDxe 经 `AuthAndReset` 加载 ABL，校验哈希段（含 `sha384(FV)` 与 3 张 vivo X.509 证书）；改后认证失败、无 fastboot；ABL 无 A/B 回退（只有一条 `[ABL]` 配置绑定 `abl_a`） | 已确认/不可行 |
| 7 | 改 TZ / hyp / keymaster 等 PIL 镜像 | `hyp_a` 有 `qhee_hyp_client_pil_auth_continue`、`tz_a` 有 “Failed to authenticate” 等认证 | 已确认/不可行 |
| 8 | UEFI 变量库 / `BootNext` / BDS | `efisp` 分区不存在；旧 BootNext 实验的节点类型写错（结果不完整，未复测）；UEFI 标准变量在 TEE（`uefisecapp` TA），`QSEECom_start_app` 失败（`TZCom_getRootEnvObject ret=1`）；`DefaultBDSBootApp=LinuxLoader` 在 FV 内且优先于 BootNext | 未证实/低概率 |
| 9 | EDL 9008 刷机 | 需要 vivo 签名 firehose（未取得）；`oem reboot-edl` 在锁态需内置公钥 “chocolate” 验签 | 不可行 |
| 10 | `vivo_bsp unlock_vivo` 栈溢出 | OS6 验证器 `0x43d8c` 范围检查 `0x201≤len≤0x2FF`（前缀拷贝 ≤0xFF），canary(`0x3e8`)/saved x30(`0x400`) 不可达；0x410 错误 canary 载荷真机返回正常 FAIL（未进 0x147c） | 已证伪（OS7 未复核，但结构同） |
| 11 | CVE-2026-24085/24087/24088/24091/24092 等 OS4 静态匹配 | 24087 候选命令实测无命中；24090 选择器匹配但下游 fail-closed；24089 无补丁/映射未分析；Lenovo RPMB PoC 仅结构线索 | 未证实/无利用 |
| 12 | 临时 root（CVE-2026-99491 及现用 SukiSU） | 只提供当次 root（uid0），重启失效；不改启动链 | 已确认，不能持久 |

---

## 2. 路线二：不解锁情况下篡改启动链 / 绕过 verity

| # | 路线 | 结果与阻断 | 状态 |
|---|---|---|---|
| 13 | 自签/alg=0 vbmeta（旧 TestA/B/C） | 缺 custom key 或 alg=0 被拒（OS4 真机失败）；OS7 上公钥校验只认 OEM 公钥（见路线三） | 已判死 |
| 14 | userspace dm-verity/FEC | `dm_verity_fec_vivo` 会把篡改块用 FEC 还原（单字节/256B/4KB/118KB 全被纠正）；`veritymode=logging` 无效；dm-linear 逻辑分区只读、底层 super 写需 sync | 已证伪（OS4 实测） |
| 15 | `oem`/`vgc` 的 userspace legacy vverify（无锚定：fs_mgr→libfec `fec_open`→`parse_vbmeta_from_footer`→`avb_vbmeta_image_verify(...,NULL,NULL)` 接受 alg=0） | OS4 两次真机尝试（主镜像 + TestA）均启动失败、退回 ABL fastboot；下游拦截原因未定位（`parse_test` 的 parse 调用返回 0）；OS6/OS7 未复测 | **未复核（方向 2，仍开放）** |
| 16 | OS7 cmdline 注入 `androidboot.veritymode=disabled`（方向 1） | 阶段1：手工 GpuConfiguration 记录（26B）被 ABL 接受、cmdline 出现 `msm_kgsl.preempt_enable=1`（PASS）；阶段2：58B 多 token 值被 OS7 解析器截断到 `=1`，`ro.boot.veritymode` 仍 `enforcing`（FAIL） | 已证伪（2026-12-19） |
| 17 | `androidboot.flash.locked=0` 等单字符 token 注入 | 解析器允许 `key=单字符值`；这类 token 只能得到 fastbootd 伪造解锁（需确认 fastbootd 检查哪个属性），**不产生 root**；multi-char 的 `verifiedbootstate=orange` 不可注入 | 未进一步利用（对 root 无直接帮助） |

---

## 3. 路线三：Yellow（锁定 BL + custom key）—— 阻碍点清单

### 3.1 机制与产物（已做）

- `avb_custom_key` 虚拟分区写入 devinfo（OS7：长度 `0x94`、数据 `0x98`；ABL 内存 `0xb89bc/0xb89c0`），flash handler `0x70154`（锁态门）→ `0x702a4` → 写函数 `0x28e64`；erase `0x71618`。写 key 需解锁态。
- 产物（`out/custom_key_route_os7/`，AVB 结构/签名/hash 离线三重验证通过，手机端哈希一致）：
  - `avb_custom_key.bin`（`0cf87628…`）
  - `vbmeta_A.img`（空 descriptor + flags=1，`4f5aee59…`）
  - `vbmeta_B.img`（OEM 7 chain + init_boot 链公钥 custom，`8eda6cb7…`，已弃用）
  - `init_boot_patched_resigned.img`（SukiSU patched + 内嵌 vbmeta 重签，`97749754…`）

### 3.2 阻碍点（2026-12-19 独立复核，OS7 与 OS6 同构）

| # | 阻碍点 | 证据（地址为 OS7；OS6 见 docs/57 §5） | 状态 |
|---|---|---|---|
| 18 | **公钥校验只信任 OEM 公钥**：`ValidateVbmetaPublicKey 0x46f50` / `ValidatePartitionPublicKey 0x471dc` 中 getter(0x290b4) 的输出（经 helper 0x48178 写入调用者 `[sp+0x10]/[sp+0xc]`）**从未被读取**；只有 `pk_len==520 && memcmp(pk, OEM 0x938e0)==0` 才经 `0x48100` 置 `is_trusted=1`（`0x48100` 仅 `0x47190`/`0x47434` 两个调用点） | OS7 capstone 复核 + 独立子代理；OS6 同构（0x45b0c / 0x46cbc / 0x45d4c/0x45ff0） | 事实 |
| 19 | **custom key 只在“警告屏文案”里出现**：`GetCertFingerPrint 0x3ff7c`（getter 唯一 bl 调用者）→ 受信表填充 `0x40a4c`（表 0xa0f50、步长 0x578、+0x460 写 `ID: %02x…`）。该表实为**启动警告屏文案表**（yellow/orange/red 文案）；`0x40a4c` 仅被警告屏状态机 `0x40e28`/`0x428d4` 调用，ID 串无人读取 | trusted-table-trace 子代理全量 xref（docs/57 §7） | 事实 |
| 20 | **“devinfo 公钥表”实为 libavb persistent-value 存储**（OS7 0x29144 / OS6 0x1f754；AvbOps +0x60/+0x68），内容 `avb.managed_verity_mode`/`avb.persistent_digest.*`，不是公钥表；本机 8 项全 0 | 同上 | 事实 |
| 21 | **yellow 状态无置位者**：`0x3d480` 计算设备状态：is_unlocked→orange；否则 `AvbOps->user_data[0]` 非 0→yellow；否则 green；失败→red。全 AVB 模块内该字节只在两个校验器里被 `strb wzr` 清零，**无任何置位代码** | trusted-table-trace；OS6 同构（0x3e078–0x3e0a4） | 事实（静态置信 ~0.85） |
| 22 | **flags 被 vivoroot 门控**：`avb_append_options 0x4b78c` 不读 vbmeta flags；veritymode=disabled 由全局 `0xba80c` bit0 决定，而它来自 `0x44f04` 读 secure/persist 首 0x400 并验 `vivoroot`（本机全 0 → 门控为 0）；`VERIFICATION_DISABLED` 同理 0xba808。→ 方案 A 的 flags=1 不会关 verity | abl-static + 复核（docs/55 §3） | 事实 |
| 23 | **OS6 同样**：custom key 不进信任判定、flags 同样 vivoroot 门控 | docs/57 §5 | 事实 |
| 24 | **上次 OS6 RED 的 nbf 缺陷**（init_boot hash nbf=189 不对齐）已修；但即便修复，仍会在公钥校验被拒 | docs/51、docs/57 | 已确认 |
| 25 | **回锁 RED 无恢复**：失败后 fastbootd/recovery 被 AVB 阻断，锁定 ABL fastboot 不能刷写，恢复=官方售后（slot b 未验证可回退） | OS6 实测；docs/55/56/57 | 已确认 |
| 26 | `lock_vivo` 是否清 custom key | 静态未见引用（仅 getter 引用字段）；无真机回读（已不再相关） | 静态推断 |

### 3.3 其他已排除的“yellow 旁路”

| # | 旁路 | 结果 |
|---|---|---|
| 27 | 改 devinfo 里的 custom key 内容使 OEM memcmp 命中 | 不可能（校验对象是 vbmeta 公钥，不是 custom key；且无法伪造 OEM 私钥） |
| 28 | 改顶层 vbmeta 让 public key 等于 OEM 公钥 | 需 OEM 私钥签名，做不到 |
| 29 | 用 `flags=1` 关闭 verity、跳过校验 | OS7/OS6 均被 vivoroot 门控；方案 A 还会因无 hashtree descriptor 在用户态出问题 |
| 30 | 改 `vbmeta_system` / 链上公钥绕过 | 与 18 同理；顶层公钥校验已先失败 |
| 31 | 从 Android 用户态改 `ro.boot.*` 属性 | 启动早期属性只读；不影响 ABL 校验 |

---

## 4. 再次检查清单

| 项 | 上次核查方式（2026-12-19） | 结论 | 不确定性 |
|---|---|---|---|
| OS7 ABL 校验回调是否用 custom key | 自写 capstone 反汇编 0x46f50/0x471dc + sp 访问扫描 + `0x48100` 调用点枚举 | 否（只用 OEM 公钥） | 低（~0.05 残余：间接/别名写入未穷尽） |
| OS7 yellow 状态是否有置位代码 | AVB 模块 0x44000–0x4c000 的 strb/指针写枚举 | 否 | 中（~0.85） |
| OS7 受信表/警告表消费者 | 全量 adrp 扫描 + 调用链 | 仅警告屏文案 | 低 |
| OS6 同构性 | 自写反汇编 0x45b0c/0x46cbc/0x44088/0x4a0bc | 同 OS7 | 低 |
| OS6/OS7 其他分区是否含 custom key 消费者 | 61 个 OS7 分区镜像字符串扫描（`avb_custom_key`/`GetUserKey`/`custom_key`） | 无（只有 ABL） | 中（二进制里可能被压缩/加密；UEFI 驱动未逐个逆向） |
| devinfo 解锁位=1 + 无票据时的 OS7 行为 | OS4/OS6 实测拒绝启动；OS7 静态只看到日志分支 | 未在 OS7 实测 | 中（需要至少一次真机重启实验，风险=停在 fastboot） |
| “写 devinfo 解锁位→进入解锁窗口→写 key→lock_vivo 回锁”在 OS7 是否可行 | 未执行（因 yellow 已判死） | 未验证 | — |
| OS7 GpuConfiguration 注入多 token | 实测阶段1/2 | 单字符值限制（OS7 收紧） | 低 |

---

## 5. Yellow 路线还有哪些方式可以触达（剩余可能）

**前置认知**：所有“通过数据（devinfo/vbmeta/属性）让 ABL 信任 custom key”的路径都已封死；yellow 若要出现，只能改变 ABL 的**代码行为**或它读取的**信任数据源**。以下是目前能看到的所有剩余可能（按可行性排序）：

1. **ABL 运行时漏洞（唯一直接通向 yellow 的技术路线）**
   - 需要：在 ABL 验证之前拿到代码执行，把 `is_trusted` 置 1（或 patch `0x46f50` 分支），同时让 `user_data[0]` 也可被置 1（或直接把状态设为 2）。
   - 现状：无已验证 ABL 漏洞。OS6 `unlock_vivo` 栈溢出已证伪（OS7 结构同，未复核）；CVE-2026-24085/24087/24088/24091/24092 只有 OS4 静态匹配、无利用点（24087 测试过一条命令无命中）；fastboot `oem` handler 未系统 fuzz。
   - 限制：即使成功，只影响当次启动（内存状态），跨正常重启必须每次重新触发 → 若只做运行时 patch，**不构成“跨重启持久 root”**；除非同时找到可持久化的信任数据写入点（目前未见）。
   - 成本/风险：高；需要新的漏洞研究。
2. **持久修改 ABL 的 OEM 公钥/校验分支**（把 0x938e0 换掉或把 0x470a0 的 memcmp 改掉）
   - `abl_a` 由 UEFI PILDxe（`AuthAndReset`，哈希段 + 3 张 vivo X.509 证书）验签；OS4 改过的 ABL 无法启动/无 fastboot；ABL 无 A/B 回退。
   - 要改 UEFI 验签又需改 `uefi`/`imagefv`（同样在签名链内）。→ **不可行**。
3. **找第二个读取 custom key 的组件**：
   - 已扫 61 个分区镜像，除 ABL 外无 `avb_custom_key`/`GetUserKey`/`custom_key` 字符串；受信表（0xa0f50）已证为警告屏文案表；devinfo“公钥表”实为 persistent-value 存储。
   - 若要彻底排除：逐驱动逆向 UEFI 固件（`uefi_a`、`imagefv_a` 内的 PE）中读取 devinfo 偏移 `0x90/0x94/0x98` 的代码——未做，概率低。
4. **设备状态（yellow）的其他置位来源**：
   - OS7 `0x3d480`：`is_unlocked→1(orange)`、`user_data[0]!=0→2(yellow)`、否则 0(green)，失败→3(red)。`user_data[0]` 无人置 1；`is_trusted=1` 只在 OEM memcmp 相等时。→ 无数据路径。
5. **间接相关（不产生 yellow，但可能给持久 root 的其他方向）**：
   - 方向 2：OS7 的 `oem`/`vgc` userspace legacy vverify（无锚定）复核（docs/42/45 遗留，OS7 未测）。
   - UEFI 变量/BDS/BootNext 修正后复测（低概率；README 记载旧实验节点类型写错，未复测）。
   - 新漏洞挖掘（ABL/UEFI/TZ/kernel）——注意单次代码执行不持久（需配合无锚定校验路径或可持久修改的信任数据）。

**结论**：在 OS7（以及 OS6）上，“yellow 路线”当前**没有可上机、可验证的触达方式**；唯一理论出口是 ABL 运行时漏洞且不足以单独形成跨重启持久 root。建议把后续精力放在方向 2（userspace legacy vverify）或新漏洞研究，而不是继续 yellow 的数据面尝试。

---

## 6. 附：当前基线（供后续实验引用）

- 设备：`<serial>`；OS7 `CP2A.260605.016 release-keys`（`PD2337_A_17.3.9.2.W10`）；slot `_a`；`verifiedbootstate=green`、`flash.locked=1`、`veritymode=enforcing`、SELinux Enforcing；内核 `6.1.172-android14-11-maybe-dirty`。
- `uefivarstore`：已恢复为 `device_dump/os7-pre-dir1-20261219/uefivarstore.img`（sha `6e6396a8…`）；`/proc/cmdline` 无 `msm_kgsl` token（无 GpuConfiguration 记录）。
- 关键文件：`docs/55`（OS7 ABL/产物）、`docs/56`（阶段交接）、`docs/57`（独立复核+演练+方向3+方向1 实测）、`docs/51`（OS6 RED 复盘）、`docs/42`/`docs/45`（oem legacy vverify 历史）。
- **本轮未对设备进行任何写入/重启；临时 root 需用户手动触发。**
