# 21 · 历史计划：路线②——在带完整签名链的启动环境里找可持久化的代码执行

> 2026-12-03 · 前提已变：不再指望 vivo 发票据，改为自己找漏洞
> 设备：PD2337B / SM8650 / OriginOS 4 `14.0.18.7` / 内核 6.1.57
> 已具备：CVE-2026-99491 内核层 root（uid0、可直接读写块设备、SELinux permissive），重启丢失
> **状态更新（2026-12-13）**：本文按“持久化 root”编写，现作为历史研究计划保留。项目最终目标已改为绕过 Bootloader 解锁鉴权并验证解锁状态跨正常重启保持；本文的 uid0 成功标准已被取代，单独达成本文标准不代表项目完成。见 `docs/00-charter.md` 与 `docs/23-progress-and-todo.md`。

## 0. 先明确"什么才算成功"

三条已判死的路（见 [docs/20](20-offline-verdict.md)）不再重复。要在**不动签名组件**的前提下拿到持久 root，必须命中下面之一：

| 编号 | 条件 | 说明 |
|---|---|---|
| **P1** | 让已签名组件在启动时执行我们的代码 | 内存补丁、ROP、或被其解析的数据结构注入 |
| **P2** | 未签名的可写输入影响启动决策 | 例如某个可写分区里的标志位能让校验被跳过 |
| **P3** | 摧毁校验实现本身 | 解析器漏洞（越界写/类型混淆）→ 改掉内存中的校验结果 |

判断标准：重启后 `id` 仍为 uid0，且不依赖每次手工跑 99491。做不到就不算完成。

## 1. 攻击面清单（按"可达性 × 持久性 × 无需外部交互"排序）

| # | 输入 | 谁读它 | root 可写 | 是否验签 | 可疑点 |
|---|---|---|---|---|---|
| 1 | `misc`（bootloader_message/BCB） | ABL | 是 | 不验签 | ABL 里有 `boot-recovery`×3、`misc`×15；经典命令块解析是 bootloader 漏洞高发区 |
| 2 | `devinfo`（4 KB） | ABL | 是 | 不验签 | 已知处理 0x0d/0x0e/0x0f/0x90；其余字段未枚举 |
| 3 | `qmcs`（FAT32，30 MB，当前空） | 未知 | 是 | 不验签 | 若任何组件从 FAT 加载 EFI，就是现成注入点（本项目已确认 ABL 里**没有** `efisp`/`.efi` 字符串，但 UEFI 侧还没查完） |
| 4 | `persist`（96 MB，前 16 B 全 0） | 未知 | 是 | 不验签 | 需确认启动链是否读它（vivo 常把校准/日志放这儿） |
| 5 | `vbmeta_oem` / `vbmeta_vgc` | LinuxLoader/ABL | 是 | **alg=0，无签名** | 若其 flags/描述符参与 AVB 决策，就是"未签名输入影响校验"的典型 |
| 6 | `uefivarstore`（512 KB） | UEFI | 是 | — | 运行期变量后端未决；旧测试存在设备路径缺陷（docs/14、docs/16），需先复核可见性 |
| 7 | `xbl_config`（225 KB） | XBL | 是（待验证） | 需查哈希段 | 影响 XBL 的镜像加载策略；若能改且不验签，价值极高 |

## 2. 阶段划分与判据

### 阶段 0 · 设备回连后 30 分钟（只读，零风险）
1. `scripts/collect_boot_logs.sh` 抓 `logfs` / `logdump` / `xbl_sc_logs` / `misc` / `devinfo`。
2. 补抓未 dump 过的分区：`qmcs`、`persist`、`xbl_config_a/b`、`misc`。
3. 记录 `cat /proc/cmdline`、`getprop | grep -i boot`、`blockdev --getro`、`dmesg | head -200`。
- **判据**：日志里是否出现 ABL/镜像的验签或哈希校验记录。有 → 说明校验真在跑（P3 才有意义）；没有 → P2 的概率上调。

### 阶段 1 · `misc`/BCB 解析审计（最高优先）
- 静态：定位 ABL 中 `boot-recovery`（0xbb5f5 附近）与 `misc`（0xb2de5 附近）的引用点，恢复结构体布局与长度校验。
- 动态：只写合法 BCB 的 `command="boot-recovery"`，验证设备是否按命令进 recovery（证明路径可达、且可回退）。
- **判据**：找到固定长度栈缓冲或未校验长度 → 写 PoC 验证可控写；找不到 → 转阶段 2。

### 阶段 2 · `devinfo` 全字段枚举
- 静态：扫 ABL 中所有以 devinfo 缓冲为基址的读取（`ldrb w?, [x?, #imm]`），把 imm 全列出来，逐个看语义。
- **判据**：存在"跳过校验/强制解锁/允许未签名镜像"语义的字段 → 直接进 P2 验证。

### 阶段 3 · `qmcs` / `persist` 加载路径
- 静态：在 ABL 与 UEFI 全部 DXE 里搜 `SimpleFileSystem`、`LoadImage`、`\.efi`、`FAT`、`efisp`。
- **判据**：存在"从可写 FAT 加载 EFI 且不验签"的路径 → 持久化注入点，优先级最高。

### 阶段 4 · 未签名 vbmeta 描述符
- 静态：LinuxLoader 的 AVB 解析（描述符标签 `HaTr`/`AvbH`/`chain partition`），确认是否读 `vbmeta_oem`/`vbmeta_vgc`，以及是否采信其 flags。
- **判据**：若 flags 能影响"是否校验 boot"，就是干净的 P2。

### 阶段 5 ·（可选）UEFI 解析器内存破坏
- 目标：`pe_root_18ccf8_gz0_8_289590_18.efi` 的配置解析器、QcomBds 的 boot option 处理。
- **判据**：可控长度/索引进入拷贝或数组下标。

## 3. 实验纪律（每次写入都必须能回退）

- 这些分区的备份仅在 Android 仍能启动且可重新取得 uid0 时，才可能用于恢复；若系统无法启动，当前没有独立恢复通道。不能把分区备份等同于保证可回退。
- **不写** `abl_a` / `abl_b` / `xbl*` / `tz` / `keymaster` / `uefisecapp`：一旦写坏，本机没有 fastboot（fastboot 在 ABL 里）、没有签名 firehose，等于砖。
- 每次写入前：`dd` 备份到 `device_dump/before-<part>-<ts>.img` + sha256 记录；写入后立即回读校验。
- 每次只改**一个**变量；失败先恢复分区，再重启，不要带着坏数据重启。
- 每次实验前确认：Android 能启动 + 99491 能拿到 uid0 + 备份哈希已记录。

## 4. 工具与产出

| 用途 | 工具/脚本 | 状态 |
|---|---|---|
| XBL/PE 静态分析 | `scripts/re_xbl.py`、REA(ghidra)、capstone/lief 临时脚本 | 已有 |
| 启动日志只读采集 | `scripts/collect_boot_logs.sh` | 已有（未在真机跑过） |
| 分区备份/恢复 | `scripts/dump_restore.sh` | **待写** |
| 实验记录 | `docs/22-*` 起，按实验编号，事实/推断/未知分层 | 待建 |

## 5. 工作区整理：已做的与待确认的

**已做（安全、可核验）**
- 删除 `out/os4-kallsyms.txt.kallsyms`：与 `out/os4-kallsyms.txt` sha256 完全相同（`514d09f3…`）的重复文件。
- 把 `rom/os4/images/`、`rom/images/` 里启动链用得到的小镜像（abl/xbl/xbl_config/uefi/vbmeta*/devcfg/keymaster/aop*/qupfw/shrm/featenabler/tz/hyp/imagefv/uefisecapp/boot/init_boot/vendor_boot/dtbo/misc/devinfo）复制到 `out/images/os4`、`out/images/os5`，各 236 MB —— 这样删掉 `rom/` 的解包目录后仍能继续做静态分析。

**待你确认（不可逆，合计约 37 GB）**

| 项 | 大小 | 建议 | 影响 |
|---|---|---|---|
| `rom/payload.bin` | 8.2 GB | 删 | OS5 全量包的 payload，与 zip 内容重复；需要时从 zip 重解 |
| `rom/os4/payload.bin` | 7.2 GB | 删 | OS4 同上 |
| `rom/images/`（system/vendor/product/modem/dsp 等） | 12 GB | 删 | 可从未删的两个 zip 重新解包 |
| `rom/os4/images/` 同名大件 | 10 GB | 删 | 同上 |

保留：两个全量包 zip（15.4 GB）、`device_dump/`（2.1 GB）、`out/`、`third_party/`、`vivo_unlock_NekoYuzu/`（1.4 MB，**不是空目录**——之前我记错了，实际有 BDS/Preload/LinuxLoader/varstore_fs.py）。

风险：删掉解包目录后，若日后再要 `system.img` 之类，需要 payload 解包工具（本机是否具备未验证）。
## 7. 阶段 4 进展（2026-12-03 静态）

在 `out/abl-os4/pe_fv0__48_lz_0__78_1c.efi` 中定位到 AVB/解锁相关的三处字符串与一处代码：

| 项 | 位置 | 语义 |
|---|---|---|
| `avb_custom_key` ×4 | 字符串 @0xb5713 | 与 `IsAllowUnlock is %d`、`Unable to open UBI Protocol`、`Image size mismatch`、**`erasing avb_custom_key`**、`fastboot check Signature fail` 相邻 |
| `chain_partition` ×2 | @0xb5ee9 | `AVB: chain_partition_name %a use AVB_DESCRIPTOR_TAG_CHAIN_PARTITION`、`Invalid rollback_index_location`、`Persistent digest does not exist` |
| `IsAllowUnlock is %d` | 文件/VA 0xb56c3 | 唯一引用点 **0xa895c** |
| 调用上下文 | 0xa8954–0xa8960 | `ldr w2,[x19,#0x1e8]`（x19=0xf5000 全局 allow 状态）→ `add x1,#0x6c3` → `bl 0xaf940`（打印） |

**判断（中高）：** ABL 里 `avb_custom_key` 的处理是「允许解锁时**擦除**自定义密钥」这一标准方向，与本需求（未锁状态下采信自定义密钥）相反；且本机 GPT 无该分区。阶段 4 暂无可利用点，除非能证明 `allow_unlock`（全局 `0xf5000+0x1e8`）可被可写数据影响并让 ABL 走进"信任自定义密钥"的分支——目前未发现该分支。

## 8. 收尾状态（设备始终未回连）

| 项 | 状态 |
|---|---|
| docs/20 四条路线判定 | 完成（efisp/avbroot/解锁/patched ABL 全判死，见 docs/20） |
| 启动链签名证据（vivo X.509 链） | 完成 |
| 阶段 3 实验包（qmcs FAT16 + 良性 EFI） | **就绪，未上机** |
| 阶段 0 只读采集脚本 | 就绪（`scripts/collect_boot_logs.sh`） |
| 备份/恢复脚本 | 就绪（`scripts/dump_restore.sh`） |
| 阶段 1/2/4/5 | 静态部分见上；动态部分需设备 |
| 工作区清理 | 小件已清；37 GB rom 解包目录**待确认** |

**设备一连上，按顺序执行：**

1. `adb devices` → `adb shell id`（确认 uid0）
2. `sh /data/local/tmp/collect_boot_logs.sh` → `adb pull /data/local/tmp/bootlogs`
3. `sh /data/local/tmp/dump_restore.sh dump qmcs`
4. `adb push out/qmcs_efi.img /data/local/tmp/` → `dd` 写入 qmcs → 回读比对
5. 重启，查 `logfs`/`logdump` 是否出现 `Adding new boot/driver option Boot####` 或 `BOOTAA64`
