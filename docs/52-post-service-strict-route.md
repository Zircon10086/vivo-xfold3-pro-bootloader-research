# 52 · 售后恢复后的严格研究路线（五步）

> 用户指定路线，2026-12-17 写入。设备目前在 vivo 售后刷机流程中，项目暂停；**本文件只记录路线与门槛，不代表已执行任何设备操作**。
>
> 核心事实与本次 RED 核对见 [`docs/51`](51-yellow-red-postmortem-avb-audit.md)。以下五大步骤严格按用户给定顺序执行；每步必须给出可复核证据，并经用户确认后才能进入下一步。**任何一步未过，不跳步、不合并变量、不提前回锁。**
> **项目最终目标（2026-12-17 修改）**：实现跨正常重启保持的稳定 root 能力；此前先尝试的 Bootloader 解锁（orange）路线判定为当前不可行，当前通过 **Yellow** 路线实现。Yellow 是路线/状态，不是最终目标；目标变更见 [`docs/53`](53-goal-change-20261217.md)。

## 0. 当前已知与必须带入的核对结论

- **已证实的构建缺陷**：`out/custom_key_route_os6/vbmeta_new.img` 的 `init_boot` hash descriptor `num_bytes_following=0xbd(189)` 未按 8 字节对齐；OS6 ABL 通用 descriptor 校验器 `0x4bb48` 在 `0x4bc6c` 用 `tst x0,#7` 拒绝；`docs/51` §2。所有检查到的 stock descriptor 均对齐。该缺陷由 chain→hash 重建过程引入。
- **对 RED 的判断**：若顶层 custom key 先通过，这个 nbf 缺陷是确定的结构失败点；**custom key / yellow 机制本身未被此次实验证伪**，但锁态下是否实际接受仍无设备证据。详见 `docs/51` §0、§9。
- **旧文档需带更正**：`docs/50` 的「重签 embedded vbmeta 无副作用」未证明；`docs/50` 的 `boot_patched_resigned` / boot hash 38,436,864 是过期记录（最终/设备 baseline 为 stock boot 37,842,944，实际 flash 记录未含 boot）；`docs/49` 的 `0x1f754` 标注应为 devinfo 公钥表查找，digest 路径是 `0x3f3d0`。这些都在 `docs/51` §10。
- **下一阶段不得再混合变量**：不把 custom key、vbmeta 结构（chain→hash）、flags、init_boot 补丁、boot 补丁捆绑成一次实验。

## 1. 恢复原厂启动环境

**目标**：确认设备已回到可正常启动的原厂状态，并建立完整、可校验、可回退的镜像基线。

**必须产出**

1. 设备正常开机进入系统；可进入 **Fastboot** 和 **Recovery**。
2. 记录当前版本与状态：Build、slot、SELinux、`verifiedbootstate`、`flash.locked`、`veritymode`、`vbmeta` 设备状态。
3. 确认没有残留的 custom key / 实验 vbmeta / 解锁实验状态（读 `devinfo`、`vbmeta_a/b`、`boot_a/b`、`init_boot_a/b` 等；不能只记录“green”）。
4. **完整原厂镜像备份**：
   - 与服务后系统版本匹配的官方全量包（保留原始 zip 与哈希；不要只留解包目录）；
   - 设备可读分区的完整 dump：至少 `boot`、`init_boot`、`vendor_boot`、`vbmeta`、`vbmeta_system`、`dtbo`、`pvmfw`、`recovery`、`abl`、`xbl`、`xbl_config`、`uefi`、`uefisecapp`、`tz`、`hyp`、`keymaster`、`aop`、`devcfg`、`shrm`、`qupfw`、`imagefv`、`misc`、`devinfo`、`uefivarstore` 等（按售后后实际可读范围补齐）；
   - 每个镜像的 SHA-256、大小、来源（官方包/设备 dump）、槽位；备份放在独立位置，不覆盖唯一副本。
   - 明确回滚流程：至少一条已验证的恢复路径（官方售后线刷/本地升级/可用的 fastbootd或 recovery 回刷），并写明该路径依赖哪些分区完好。
5. 在开始任何后续实验前，先做一次**原厂状态复核**（可重启一次确认 baseline 不变）。

**通过条件**：正常开机 + Fastboot + Recovery 均可用；备份完整且哈希一致；没有未记录修改；回滚流程已写在文件里；用户确认。  
**停止条件**：无法正常开机，或 Fastboot/Recovery 任一不可用，或备份/回滚不完整 → 只做恢复，不进入步骤 2。

## 2. 重新验证静态分析结论

**目标**：不是只看“函数存在”，而是把 OS4 / OS6 ABL 中 custom key 相关函数的**实际调用关系、参数、状态与分支**重新核对到可引用证据；对售后后新的系统版本重新做地址/哈希校验（地址可能变）。

**必须产出**

1. **OS4 ↔ OS6 ABL 差异表**：镜像哈希/版本、函数入口、调用者、被调用者、参数、全局状态；说明哪些是 AOSP libavb、哪些是 vivo OEM 扩展。
2. **custom key 调用链逐边核对**（每条边必须有 xref/调用点，不只列函数）：
   - `avb_custom_key` flash handler → 写函数 → devinfo 字段（写入路径）；
   - getter（GetUserKey）→ 调用者（ValidateVbmetaPublicKey / ValidatePartitionPublicKey / digest）；
   - custom key digest → trusted public key table fill → 表地址、index、digest 偏移；
   - 顶层公钥校验：硬编码 OEM 公钥（本机 0x8ddb0）与 custom/UserKey 分支；
   - `read_is_device_unlocked` ops 与锁态的关系；
   - `0x1f754` 对应表与 `0x9ac80` 表的关系（不得混称）；
   - AVB descriptor 校验：hash/chain 支持、`num_bytes_following` 8 字节对齐、hash/chain flags、header flags。
3. **OS6 新版本复核**：服务后若 build 变化，重取 `abl.img`/PE，重算哈希，重新定位本节涉及的所有地址；不能直接沿用旧地址。
4. `docs/51` 中所有“未知”项的现状表：哪些已证、哪些仍未知、为什么；不得把“代码有路径”写成“已可用”。

**通过条件**：调用关系图每一关键边都有调用点/二进制证据；OS4/OS6 差异与未知项写清；nbf 对齐/descriptor 校验的结论在新 build 上复核；用户确认。  
**停止条件**：关键调用链只有函数名没有 xref，或新 build 未做哈希/地址复核 → 不进入步骤 3。

## 3. 验证密钥持久化

**目标**：独立验证 custom key 的**写入、读取、受信公钥表更新、重启后的状态**；每一步都有可观测证据，不以 fastboot 的 OKAY 代替。

**前提（硬门槛）**：必须有一个**可独立验证的临时解锁/写入窗口**（且不依赖本步骤要验证的 custom key 路径）。若售后后的锁定状态没有这样的通道，**本步骤停住**，只做只读/静态分析；禁止为了“先试一下”擅自写分区或回锁。

**必须产出**

1. **写入**：在临时解锁窗口内，只写 `avb_custom_key`（不写 vbmeta、不刷 boot/init_boot、不改 flags）。
2. **回读**：读取 `devinfo` 中 custom key 长度/数据/valid 标志；计算 SHA-256，与写入的 520 B 公钥 blob 比对。设备侧读回与工具输出都要留存。
3. **重启后仍在**：在仍为解锁态的前提下正常重启一次，再读回 devinfo；确认长度、数据、valid 标志与重启前一致。**不能在步骤 3 回锁**。
4. **受信公钥表更新/读取路径**：通过 ABL 日志、受控运行时读取或其他可审计手段，证明 getter 取到 key、digest 被写入受信表（index、偏移、值）；若无法取得这种证据，只记录“未能验证”，**不得声称表已更新**。
5. 记录所有失败/异常与原始日志（含时间、命令、回执、dump 哈希）。

**通过条件**：写入/回读/重启持久/表更新四类证据齐全，且没有夹带任何 AVB 分区改动；用户确认。  
**停止条件**：无临时解锁窗口；回读不一致；重启后 key 丢失；拿不到表更新证据 → 不进入步骤 4/5。

## 4. 进行最小化 AVB 实验

**目标**：在**保留 OEM 验证结构**的前提下，一次只改变一个变量，逐步验证；每个实验都有完整原厂镜像、明确回滚方案与可复核日志。

**硬规则**

1. **从 OEM 结构起步**：顶层保留 7 条 chain descriptor、使用 stock 镜像、`flags=0`；第一次实验只允许改变“顶层公钥/签名”这一个变量（或经用户确认的其他单一变量）。**不得同时**改 chain→hash、flags、init_boot 补丁、boot 补丁。
2. **禁止未对齐 descriptor**：任何 hash descriptor 的 `num_bytes_following` 必须与 OEM 一样按 8 字节对齐（例如 stock init_boot hash 为 192，body 189+3 字节 padding）；不得再出现 `docs/51` 的 189 未对齐问题。
3. **校验必须走真实 descriptor 路径**：不能只做 `avb_vbmeta_image_verify`（header/签名）；必须验证 descriptor 遍历、nbf 对齐、descriptor flags、image_size/digest、chain/hash 路径、rollback、公钥/签名。以真实 ABL 的校验规则或等价实测为准。
4. **每次实验**：先离线自检 → 记录 baseline → 只改一个变量 → 设备上验证（若需要解锁/临时窗口，先确认）→ 抓日志 → 恢复 stock → 再进入下一变量。
5. **回滚**：每个实验前确认官方镜像/备份、恢复路径、槽位状态与回滚步骤；实验后必须能恢复原厂。**步骤 4 不做回锁/Yellow 验收**；任何依赖 locked 状态才能验证的测试，统一留到步骤 5。
6. 实验中如出现无法恢复、descriptor 无效、校验日志异常或设备不能进 Fastboot/Recovery → 立即停止实验，先恢复，不继续叠加变量。

**通过条件**：最小化候选通过真实 descriptor 校验；OEM 验证结构不被同时破坏；每个变量的结果、日志、回滚记录齐全；用户确认。  
**停止条件**：任何 descriptor 不合法、回滚不完整、设备恢复路径未验证、变量未隔离 → 不进入步骤 5。

## 5. 最后才进行回锁验证

**目标**：只有前四步均有可靠证据，才测试 Yellow State；验证失败时必须有恢复手段，不能再次把设备留在 RED/无恢复通道的状态。

**前置门槛（全部满足才允许回锁）**

1. 步骤 1–4 的证据已汇总结论，未决项已明确；用户明确确认进入本步。
2. 已有一条**独立于 custom key 的恢复路径**，且已演练/验证可用（官方售后线刷、本地全量包、可用的 fastbootd/recovery 回刷等）；**不能把“理论上能售后”当成已验证的恢复方案**。上一次失败后 fastbootd/recovery 被 AVB 阻断，本步不得在无独立恢复手段时进行。
3. 回锁前留存：`devinfo`、`vbmeta_b`、`boot_b`、`init_boot_b`、`logfs` 基线；尽量开启/保留 UEFI/AVB 日志；准备官方回滚镜像与操作步骤。
4. 采用**一次只改一个变量**的最终候选；不再临时增加 flags/init_boot/hash 等未验证变量。

**执行与验收**

- 回锁后第一次启动，检查 `ro.boot.verifiedbootstate` 与启动结果；若为 YELLOW 且能进入系统，再验证 root/模块，并做**正常重启**验证持久性。
- 若为 RED/无法启动：立即按预设恢复路径恢复，保留日志；不继续尝试叠加改动。
- 验收记录必须包含：回锁前状态、回锁命令回执、启动结果、`verifiedbootstate`、重启后状态、恢复/失败记录。

**通过条件**：YELLOW 启动成功 + root 可用 + 连续多次正常重启后仍保持（次数在实验计划中确定）；或失败后完整恢复且原因已定位。  
**停止条件**：没有独立恢复路径、前置证据不全、用户未确认 → **不回锁**。

---

## 6. 路线执行纪律摘要

1. **顺序**：1 → 2 → 3 → 4 → 5；不得跳步，不得把步骤 4 的变量合并成“全量一次试”。
2. **门槛**：每步结束提交证据摘要（事实/推断/未知）给用户确认；未确认不进入下一步。
3. **解锁前提**：步骤 3/4 需要可验证的临时解锁/写入窗口；没有就停在步骤 1/2，不得硬写或提前回锁。
4. **恢复优先**：任何写实验前必须有完整原厂镜像与已验证回滚；步骤 5 前必须有独立于 custom key 的恢复通道。
5. **nbf 红线**：hash descriptor 的 `num_bytes_following` 必须 8 字节对齐（`docs/51` §2.2）；任何候选先过 descriptor 校验，不能只验签名。
6. **目标与路线**：项目最终目标是实现跨正常重启保持的稳定 root 能力；Yellow 是当前选定的实现路线（此前 orange 解锁路线已判定当前不可行）。**不能把“出现 Yellow 状态”本身当作完成标准**；验收是 root 在正常重启后保持。

**当前状态**：设备在 vivo 售后；项目暂停。恢复后从步骤 1 开始，先备份原厂、再谈后续；本文件不授权直接进入任何刷写或回锁操作。
