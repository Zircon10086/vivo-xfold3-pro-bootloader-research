# 57 · OS7 yellow 路线独立复核与离线演练（2026-12-19）

> 目的：按用户要求，为避免再次因错误文件/错误操作导致 RED，开设 5 个子代理对整条链路的文件与操作做独立二次核查，并在离线虚拟设备上模拟一次真实操作。**本轮未对设备执行任何写入、刷机、重启。**
> 设备：vivo X Fold3 Pro `<serial>`，OriginOS 7 `17.3.9.2`，slot `_a`，green / locked / enforcing，临时 root（SukiSU）可用。
> 最终结论：**yellow 路线（方案 A 与 B）在 OS7 上被静态复核推翻核心前提，已暂停，不要上机。**

---

## 0. 结论（先看）

1. **产物本身全部通过独立验证**（`vbmeta_A.img`、`init_boot_patched_resigned.img`、`avb_custom_key.bin`；弃用的 `vbmeta_B.img` 仅作参照）。构建脚本可重复，重跑哈希一致。
2. **但路线前提不成立（高置信静态结论）**：OS7 ABL 的 `ValidateVbmetaPublicKey 0x46f50` / `ValidatePartitionPublicKey 0x471dc` **只比较硬编码 OEM 公钥**（`0x938e0`，sha256 `4bdf3ccd…`）；getter `0x290b4` 返回的 custom key 数据**从未被这两个回调读取**（`0x48178` 写入调用者帧 `[sp+0x10]`/`[sp+0xc]`，函数内无任何读取）。`is_trusted=1` 只经 `0x48100` 设置，而 `0x48100` 的全部调用点只有 `0x47190`/`0x47434`——即 `memcmp(pk, OEM)==0` 的相等分支。custom key 只进入 `GetCertFingerPrint 0x3ff7c` → 受信表填充 `0x40a4c`，不参与公钥信任判定。→ custom key 签名的顶层 vbmeta 会得到 `is_trusted=0` → `PUBLIC_KEY_REJECTED` → 锁态 RED。
3. **方案 A 的 `flags=1` 语义在 OS7 也不成立**：`avb_append_options 0x4b78c` 不读 vbmeta flags；`veritymode=disabled` 由全局 `0xba80c` 的 bit0 决定，而它来自 `0x44f04` 读 secure/persist 首 0x400 并验 `vivoroot` 签名（本机该区全 0 → 门控为 0）。`VERIFICATION_DISABLED=2` 同理由 `0xba808` 门控。→ 即使签名被接受，方案 A 也会以 verity enforcing + 无 hashtree descriptor 启动，可能无法挂载 system。
4. **流程层面的其他问题**（已被本次复核发现并修正进 docs/55、56）：
   - OS7 的 `oem set-gpu-preemption` **只接受 0/1**（handler `0x721c0`，`0x72220c cmp x0,#1`、`0x722218 and w8,#0xfe; cmp w8,#0x30`），原「方案 a：fastboot oem 注入」不可行；阶段 1 只能 root 直写 uefivarstore。
   - 注入的 `androidboot.flash.locked=0`/`verifiedbootstate=orange` 会覆盖 `ro.boot.*`，若不在阶段 4 前清理，会掩盖真实的 yellow/locked 判定。
   - `fastbootd` 无 adb/root shell，阶段 3「fastbootd 内 root 读 devinfo」不可执行；devinfo 分区偏移是 `0x94`（u32 len）/`0x98`（520 B data），不是 ABL 内存地址 `0xb89bc/0xb89c0`。
   - OS4 的 recsize 公式 `18+34+len+16` 错误（会生成非 4 对齐记录，正是 OS4 写坏的根因）；应用 `varstore_fs` 的 align4（90 B → 144）。
   - `check_device_unlock_auth 0x3cff8` 的 `device is unlock,do not allow boot!` 分支**只打日志后返回**（`0x3d2c8–0x3d2f8`），无重启调用；带动作的是「有记录但验签失败」`0x3d130` 与 vtrust `0x3d258`（`0x3d270 bl 0x2692c(2)`）。「解锁无票据→停 ABL fastboot」目前只有 OS4/OS6 实机历史证据，OS7 未逐指令证实。
5. **结论**：阶段 1–5 暂停，`vbmeta_A.img`/`vbmeta_B.img` 不要上机；设备保持现状（未写任何分区）。

---

## 1. 子代理分工与结论

### 1.1 avb-artifacts（产物独立 AVB 复核）— PASS

- 自写解析 + `cryptography` 验签，未复用构建脚本：
  - `avb_custom_key.bin`（520 B，sha `0cf87628…`）：bits=2048、n0inv、n、rr 全部正确，与 PEM 公钥一致。
  - `vbmeta_A.img`（8192 B，sha `4f5aee59…`）：magic/alg=1/flags=1/descriptor_size=0；auth=320、aux=4928；auth digest = sha256(header‖aux)；RSA2048 PKCS1v15 验签通过；公钥 520 B 与 blob 逐字节相同；与 stock 的差异仅在 `descriptors_size`、`flags`、auth 块、descriptor 区清零、公钥；`[5504:8192]` 全零。
  - `init_boot_patched_resigned.img`（8,388,608 B，sha `97749754…`）：footer orig=vo=3,690,496、vbmeta_size=1664；`[0:orig)` 与 SukiSU 输出逐字节相同；内嵌 vbmeta 公钥 = custom key、hash img_size=3,690,496、nbf=192、digest 重算匹配、签名通过；property descriptors 与 stock 一致；改动 831 B 全在内嵌 vbmeta 区。
- 与 stock 对照：确认没有把 `boot_a` 当 `init_boot`（boot 100,663,296 B/含 kernel；init_boot 8,388,608 B/kernel_size=0），内嵌 hash descriptor 分区名 "init_boot"。
- 设备端（adb 只读）：`/sdcard/Download/` 三件套 sha 与本地一致；目录里另有旧缺陷版 `vbmeta_B.img`（`04a23b36…`，已弃用，不刷）。

### 1.2 build-repro（构建脚本与可重复性）— PASS（自检有盲区）

- 输入映射正确：`STOCK_VBMETA=vbmeta_a.img`（slot a）、`PATCHED_INIT_BOOT=sukisu_patched_os7/init_boot_patched.img`；脚本纯离线，无 adb/fastboot 调用。
- 临时副本重跑两次，5 个产物哈希与仓库逐字节一致（确定性）。
- 风险/盲区（不改变当前产物正确性，建议后续补）：
  - 缺 `custom_key_rsa2048.pem` 会静默生成新密钥并覆盖全部产物（P1）；
  - 不校验输入哈希、不校验输出长度 8192、不校验 A 的描述符区清零/头部字段；`validate_descriptors` 对 ds=0 是空循环；
  - 缺 PATCHED_INIT_BOOT 仍 return 0（可能残留旧重签文件）；
  - 脚本 docstring 的“8192-byte stock size”不准确（分区是 65,536 B，尾部零）；`STOCK_INIT_BOOT` 为死变量。

### 1.3 procedure-audit（文档/流程审计）— 发现多个问题

- E1（阻断）：OS7 `oem set-gpu-preemption` handler 只接受 0/1 → 方案 a 不可行（且原命令参数 65 字符 > 历史 63/64 截断限制，文档写 59 是错的）。
- E2：阶段 1 注入会覆盖 `ro.boot.*`（orange/flash.locked=0），阶段 1/4/5 的 green/yellow 验收必须在清理注入之后。
- E3：fastbootd 无 adb/root shell；`0xb89bc/0xb89c0` 是 ABL 内存地址，分区偏移应为 0x94/0x98（已用 ABL 读/写路径独立确认：`0x28a24` 读 devinfo offset 0 起 0xcc8 到 `0xb8928`）。
- E4：阶段 3 “进不去 fastbootd 就跳过” 意味着锁前无法验证 key（对 docs/52 步骤 3 门禁的偏差，需用户确认）。
- E5：RED 时 fastbootd/recovery 被 AVB 阻断；无已验证独立恢复通道（rest 只剩官方售后）。
- E6：阶段 1 失败恢复未定义；可用 `oem set-gpu-preemption 1`（OS7 合法）清 token。
- E7：recsize `18+34+len+16` 公式错误；`varstore_fs set` 必须带 `--table-attrs 0x7`。
- E8：`misc.img` 的 `a8…` 占位哈希错误（实际 `0b6f5645…`），命令缺路径。
- 其余 R1–R8（devinfo 回写会清 key、与 docs/52 单变量规则冲突、回锁后应查 `getvar unlocked=no`/`current-slot=a`、清理方式、停止条件、黑屏按键组合、README 陈旧）——已反映到 docs/55/56 修正。

### 1.4 abl-static（OS7 ABL 独立静态复核）— 关键发现

- 以下地址/结论与二进制一致：flash 锁态门 `0x70154`、custom key 分支 `0x70208`、写函数 `0x28e64`、getter `0x290b4`、descriptor `tst x0,#7` @`0x4d72c`、lock_vivo `0x6f4d4` 清 devinfo 0x0d/0x0e（以 is_unlocked==1 为条件）、`lock_vivo` 不引用 custom key 字段（全镜像只有 getter 的 `0x290c8` 引用 `0xb89bc`）、stock vbmeta_a 7 条 chain/flags=0/OEM 公钥。
- **推翻的旧结论**：
  - 「getter 返回 custom key 后有 custom 分支」：错。两个校验回调把 getter 当“devinfo 已初始化”布尔门，输出未用；只信任 OEM key。
  - 「flags=1 → veritymode=disabled」：OS7 中由 vivoroot 门控（`0x44f04`→`0xba80c`），不由 vbmeta flags 驱动。
  - 「os set-gpu-preemption 可注入」：OS7 handler 只收 0/1。
  - `check_device_unlock_auth` 的拒绝分支只打日志，无 reboot 调用（需要运行时证据才能确认 OS7 的“停 fastboot”行为仍成立）。
  - AvbOps 偏移：`validate_vbmeta_public_key` 是 **+0x30**（+0x28 是 write_to_partition `0x46798`）；表初始化函数入口 `0x47e58`；受信表填充函数 `0x40a4c`（表基址 `0xa0f50`、步长 0x578、+0x460 写 `ID: %02x…`）。
- 总体判断：地址类结论可信；上述两处逻辑性结论不成立 → yellow 路线“代码层无阻碍”的结论应撤销/降级。

### 1.5 dry-run-sim（离线虚拟设备演练）— 按模型 PASS，但前提被 1.4 推翻

- 虚拟设备：以 dump 镜像初始化 vbmeta_a / init_boot_a / devinfo / uefivarstore / misc；自写最小 libavb 校验器（正/负对照通过）。
- 分区尺寸适配：vbmeta_A 8192 ≤ 65536（stock 尾部全零；刷后分区 sha 99397e23…）、init_boot 8,388,608 = 分区、key 520 ≤ 0x800。
- 模拟结论（在“custom key 被接受”的假设下）：顶层验签通过 + 0 descriptor + flags=1 → 期望 yellow + root；其余分区均不校验；对照（custom key 被拒）→ RED。
- **模型之外的关键修正**：该模拟假设“custom key 被接受”，但 1.4 的静态复核表明 OS7 的校验回调不会信任 custom key；且模型中的 flags=1→veritymode=disabled 也被 1.4 推翻（OS7 由 vivoroot 门控）。因此模拟的 yellow 结果只证明“若机制成立产物自洽”，不证明路线可行。
- 阶段 1 模拟：原命令参数 65/整条 88 字符会被 OS4 截断模型截坏；但 OS7 handler 的 0/1 限制使所有带 token 的 oem 命令直接失败 → 只能 root 直写 uefivarstore。value=` msm_kgsl.preempt_enable=1 androidboot.flash.locked=0 androidboot.verifiedbootstate=orange`（含前导空格共 90 B）→ recsize=144（align4）；`varstore_fs set` 必须 `--table-attrs 0x7`（否则写 6 个 bank）。
- 模拟发现：阶段 1 注入若不清理，`ro.boot.verifiedbootstate` 显示 orange 而非 yellow；应在阶段 4 回锁前清理（恢复 `pre_uv.img` 或 `oem set-gpu-preemption 1`）。
- 模拟发现的其它事实：OS7 secure.img 非全 0（154 非零字节自 0x2420，含 `SLPv1…` 与 `vtrust-guard.vivo.com.cn`；前 0x400 仍全 0，不影响 unlock2 读取的前 0x400 判定）；`archive/os6/custom_key_route/vbmeta_new.img` 的 nbf=189 未对齐不可误刷。

---

## 2. 真实设备只读核对（2026-12-19 12:0x）

- `adb devices`：`<serial>` 在线；`su -c id`→`uid=0 u:r:ksu:s0`。
- 属性：`CP2A.260605.016 release-keys`、slot `_a`、`ro.boot.verifiedbootstate=green`、`ro.boot.flash.locked=1`、`ro.boot.vbmeta.device_state=locked`、`veritymode=enforcing`、内核 6.1.172、SELinux Enforcing。
- `/sdcard/Download` 三件套 sha 与本地一致（`0cf87628…`、`4f5aee59…`、`97749754…`）；旧 `vbmeta_B.img`（`04a23b36…`）仍在，弃用不刷。
- 分区哈希 vs `device_dump/os7-baseline-20261219`：abl_a、vbmeta_a、vbmeta_b、init_boot_a/b、boot_a/b、devinfo、misc 全部一致；**仅 `uefivarstore` 变化**（`3c4d5a95…` → `6e6396a8…`），逐字节 diff 仅 42 B，全在 DataStore 的 age/sync/timestamp 字节（age 1→3、sync 5→7 等），**记录集合完全一致，无 GpuConfiguration**。
- 新建备份 `device_dump/os7-pre-stage1-20261219/`：`pre_uv.img`（6e6396a8…，524288 B）、`pre_dv.img`（6bb408ee…，4096 B）、`pre_misc.img`（0b6f5645…，1048576 B）。
- misc 检查：全零开头，无 `bootonce`/`boot-recovery` 残留。
- **本轮未执行任何刷写、重启、解锁、写 devinfo/uefivarstore 操作。**

---

## 3. 已修正的文档

- docs/55：§0 结论行 5 改为“静态不可行”；§3 地址表更正（AvbOps+0x30、受信表填充 0x40a4c、veritymode 门控 0x44f04/0xba80c、unlock_auth 分支）；新增 §3.1/§3.2；§6/§7 之前已按“方案 A 最终、B 弃用”与阶段 1–5 修正流程更新（现整体标为暂停）。
- docs/56：§0 增加暂停警告；§1.3 更正行；§2/§3 阶段 1–5 流程已按复核修订（oem 注入失效、注入清理、devinfo 偏移、不可 fastbootd 回读、recsize 与 `--table-attrs`、RED 风险），但**整体暂停不执行**。
- docs/54：顶部加“2026-12-19 修正”注记（旧解读作废）。
- README：状态段同步（路线暂停、设备现状、secure 非全零、未做写入）。
- 产物：`vbmeta_A.img`、`vbmeta_B.img`、`init_boot_patched_resigned.img`、`avb_custom_key.bin` 均未改动（哈希不变）。

---

## 4. 设备目前状态与下一步

- 设备正常在系统（green/locked），无任何写入；临时 root 可用。`vbmeta_A/B` 均**未上机**。
- 后续若仍要追求跨重启 root，需要**重新找一条不依赖 OS7 custom key 信任的路线**（或在运行时用 logfs/更底层手段验证是否存在被静态遗漏的 custom key 路径）。在没有新路线前不再按 docs/56 执行阶段 1–5。

---

## 5. OS6 ABL 同构复核（2026-12-19，回答「OS6 yellow 是否可行」）

对象：`archive/os6/abl-unpacked/pe_fv0__48_lz_0__78_1c.efi`（782,336 B；.text RVA 0x1000/0x97000，.data 0x98000/0x26000）。

| 项 | 证据 | 结论 |
|---|---|---|
| helper | `0x46d34: add x0,sp,#0x10; add x1,sp,#0xc; b 0x1f6c4`（不分配栈，输出落调用者帧） | 同 OS7 |
| `ValidateVbmetaPublicKey 0x45b0c` | `0x45b8c bl 0x46d34`；`0x45b90 cbz x0,0x45c4c`（getter 成功）；函数内仅 `[sp,#0x18]` 一处 sp 访问（canary）→ getter 输出未读；`0x45c4c` 后 memcmp(pk, OEM key `0x8ddb0`)；等号分支 `0x45c70 cbz → 0x45d4c` | 只信 OEM 公钥 |
| is_trusted 置 1 | 仅 `0x46cbc`（`mov w8,#1; strb w8,[x20]`）；全部调用点仅 `0x45d4c`（Vbmeta 校验器 OEM 相等）与 `0x45ff0`（ValidatePartitionPublicKey `0x45d98` 的 OEM 相等）；清 0 由 `0x46c78`（调用点 `0x45c78`/`0x45f14`） | custom key 被拒 → RED |
| flags / veritymode | `avb_append_options` 0x49d28：`adrp x0,#0xb4000; add x0,x0,#0xf64; bl 0x44088`（0x44088 读 secure/persist 0x3fc、`vivoroot` 验签在 `0x44100`/`0x43cf0`）；`0x4a0bc ldr w8,[x27,#0xf64]; tst w8,#2 / #1` 选 veritymode 字符串 | OS6 的 `flags` 同样被 vivoroot 门控，不由 vbmeta flags 驱动 |

**结论**：OS6 的 yellow 路线**同样不可行**（高置信静态）。2026-12-17 的 OS6 RED（init_boot hash nbf=189）只是其中一个缺陷；即使修复 nbf，custom-key 顶层 vbmeta 也会在 `ValidateVbmetaPublicKey` 被拒。OS6 不能作为退路。

---

## 6. 下一步可行性研究方向（按优先级）

1. **cmdline 注入压制 userspace dm-verity（新方向，最值得先验证，成本低、可逆）**
   - 依据：ABL 自身写入 `androidboot.veritymode=enforcing`（OS7 由 0x4ba2c 经 0xba80c 门控），而 uefivarstore 的 `GpuConfiguration` 值会作为额外 cmdline token 追加；OS4 实测注入的 `androidboot.veritymode=logging` 曾被 init 采纳。
   - 思路：root 写 `GpuConfiguration` = ` msm_kgsl.preempt_enable=1 androidboot.veritymode=disabled`（可再加 `androidboot.selinux=permissive`）→ 重启后检查 `ro.boot.veritymode` 是否为 `disabled`、dm-verity 是否未建立（`/sys/block/dm-*/dm/name`、dmesg）。若成立 → 可修改 system/vendor 内容并在重启后保留，且 **vbmeta 完全不动、仍 green/locked**；后续再解决 super/EROFS 持久化修改（需 PC 端工具或块级原位修改）。
   - 可逆：若启动异常，从 ABL fastboot 执行 `fastboot oem set-gpu-preemption 1`（OS7 接受 0/1）即清除注入 token → 重启恢复。仅改 uefivarstore，不动分区/解锁位。
   - 先决验证：① 注入 token 与 ABL 自身 token 的先后（init 对重复 `androidboot.*` 取首个）→ 看 `getprop ro.boot.veritymode`；② OS7 userspace 是否真的在 `disabled` 时跳过 verity。
2. **oem / vgc 的 userspace legacy vverify（无锚定）路线**：复核 OS7 的 fs_mgr/libfec 代码路径是否仍接受自签/alg=0 内嵌 vbmeta；复现 OS4 TestA 启动失败的下游根因；若能通，改 oem 分区（oem.prop 等）即可持久影响启动属性。docs/42 遗留、OS7 未复核。
3. **受信公钥表（0xa0f50）与 devinfo 公钥表（OS6 0x1f754 区域）消费者追踪**：确认 custom key 是否真的没有任何其它消费路径（便宜但低概率翻盘）。
4. **UEFI 变量/BDS/BootNext 路线**：README 记录「旧 BootNext 实验节点类型写错，原始结论不完整」；可按修正后的节点类型复测（低概率）。
5. **新漏洞挖掘（ABL fastboot/OEM 命令、UEFI、TZ、kernel）**：成本高；且单独的 ABL 代码执行只影响当次启动（下一重启仍校验），除非能配合上述无锚定/弱校验路径，否则不直接产生跨重启 root。

---

## 7. 方向 3 追踪结果（trusted-table-trace，2026-12-19，已关闭）

子代理 `trusted-table-trace` 对 OS7（`out/abl-os7/…efi`）与 OS6（`archive/os6/abl-unpacked/…efi`）做了全量 xref 追冷：

1. **`0x40a4c` 不是「受信公钥表填充」，而是「启动警告屏文案初始化」**：表基址 `0xa0f50`、步长 `0x578` 的 11 个 entry 是警告屏文案描述表（entry0 = `Your device has loaded a different operating system…`、entry1 = boot loader unlocked…、entry2 = device is corrupt…、entry10 = ERROR: Antirollback error!）。`0x40a4c` 初始化 entry、并在 idx==0 时调 `0x3ff7c GetCertFingerPrint`（读 custom key → SHA-256 → `ID: %02x…` 写入 entry+0x460）。该 ID 串**没有任何代码读取**（纯显示数据）。
2. **调用链与 AVB 无关**：`0x40a4c` 仅被 `0x40e70`（函数 0x40e28，警告屏状态初始化）与 `0x42a78`（0x428d4，警告屏按键状态机）调用；`0x40e28` 由 `0x3c048`（启动决策/警告屏）调用，处理 green/yellow/orange/red 文案；定时器回调 `0x42460` 只读 entry 的标志字，不读 ID/密钥。没有一处进入 `avb_slot_verify`（`0x4891c`）或两个公钥校验回调。
3. **OS6 的「devinfo 公钥表 0x1f754」实为 libavb 的 persistent-value 存储**（OS7 对应 `0x29144`；AvbOps +0x60/+0x68 的 read/write_persistent_value），内容为 `avb.managed_verity_mode` / `avb.persistent_digest.*` 之类，**不是公钥表**；本机 devinfo 该 8 项全 0。OS6 的 0x9ac80 表同样只是警告屏文案表。
4. **devinfo custom key 的全部访问点**：getter 0x290b4 的调用者只有 `0x3ffd4`（GetCertFingerPrint）和 helper 0x48178（两校验器，输出未用）；OS6 同构。无其它函数指针/别名写入。
5. **yellow 状态的置位来源缺失**：`0x3d480` 计算 `[x19+0x438]`：is_unlocked → 1(orange)；否则读 `AvbOps->user_data[0]`（0x810 缓冲）→ 非 0 → 2(yellow)，否则 0(green)；失败 → 3(red)。全 AVB 模块内 `user_data[0]` 只在两个校验器中被 `strb wzr` 清零，**没有任何代码把它置非 0**；`is_trusted=1`（0x48100）同样只在 OEM memcmp 相等分支调用。→ custom key 既不能改变 is_trusted 也不能改变该 flag，无法产生 yellow（OS6 0x3e078–0x3e0a4 同构）。

**结论**：方向 3 无翻盘点（无 custom-key 其它消费路径）——静态高置信（约 0.95；残余不确定性仅为极复杂别名/间接调用写入 user_data[0]）。yellow 路线彻底关闭。

---

## 8. 方向 1 实测结果（2026-12-19，已证伪）

目标：在锁态（不解锁、不改 vbmeta）下，通过 uefivarstore 的 `GpuConfiguration` 注入 `androidboot.veritymode=disabled`，让 Android 用户态跳过 dm-verity。

### 8.1 测试 1（手工记录格式能否被 ABL 接受）— PASS

- 背景：OS7 上 `oem set-gpu-preemption` 在锁态被拒（`Command is not allowed in Lock State`），无法让 ABL 自己建 GpuConfiguration 记录作为模板。
- 做法：从手机当前 uefivarstore 解包（保留全部既有记录），在 p2_b0/b1 的 vivo 组（GUID `882f8c2b-…`）追加 `GpuConfiguration`，值 ` msm_kgsl.preempt_enable=1`（26 B），`recsize=80`，`props/resv` 取 OS4 ABL 记录的值 `0x8be4df61/0x11d293ca`（OS7 基线里 ABL 写的 `RunCycles` 记录也同值）。镜像 sha `6a822a5c…`。
- 结果：写后回读 sha 一致；重启后 `/proc/cmdline` 出现 `msm_kgsl.preempt_enable=1` → **OS7 ABL 接受并读取了手工记录**。设备仍 `green/locked/enforcing`。

### 8.2 测试 2（注入 `androidboot.veritymode=disabled`）— FAIL

- 镜像：在测试 1 基础上把值改为 ` msm_kgsl.preempt_enable=1 androidboot.veritymode=disabled`（58 B，`recsize=112`，`props/resv` 不变），sha `22806e9b…`；写后回读 sha 一致；重启。
- 结果：`getprop ro.boot.veritymode` 仍为 **enforcing**；`/proc/cmdline` 里只有 `msm_kgsl.preempt_enable=1`，**没有 `androidboot.veritymode=disabled`**（`/proc/cmdline` 其余 token 与基线相同）；`verifiedbootstate=green`、`flash.locked=1`、`slot=_a`；dm 设备数量与基线相同；系统正常启动。
- **原因（静态）**：OS7 ABL 的 cmdline 构造对 `GpuConfiguration`（0x13f7c 取值 → 0x14044–0x140e4 处理）与 `HwFenceConfiguration`（0x13d28 → 0x13e00–0x13e94）都把变量值当作**单个 `key=X`**（X 为 1 个字符）解析：扫到第一个 `=` 后，把 `buffer[i+1]` 视为值的 1 个字符，然后 `strb wzr, buffer[i+2]` 截断其余内容（Gpu：`0x140e4 strb wzr,[x25,#0x416]`，HwFence：`0x13e94 strb wzr,[x22,#0x52]`）。所以 58 B 值只保留了 ` msm_kgsl.preempt_enable=1`。
- 即：OS4 时代“GpuConfiguration 值可携带任意多 token”（docs/40 实测 131 B 完整进入 cmdline）在 **OS7 上已被收紧**；多 token 注入通道失效。

### 8.3 清理状态

- 已用测试 0 的备份把 uefivarstore 精确恢复为 `6e6396a8…`（写后回读 sha 一致），重启复核：`ro.boot.veritymode=enforcing`、`verifiedbootstate=green`、`flash.locked=1`、`slot=_a`，`/proc/cmdline` 无 `msm_kgsl` token → 与开始时基线一致。
- 全程只写 uefivarstore（可恢复），未改 vbmeta/devinfo/解锁位。

### 8.4 结论

- 方向 1 以“GpuConfiguration 多 token 注入 → veritymode=disabled”的形式**证伪**。
- 若还有“单字符值 token”可利用？可注入形如 `键=X`（X 单字符）的 token（如 `androidboot.flash.locked=0`），但 `androidboot.veritymode` 需要 `disabled`（多字符）因此不可用；`androidboot.selinux=permissive` 等同样不可用。
- 其余方向（docs/57 §6 的 2–5）尚待评估，建议转方向 2（oem/vgc 用户态 legacy vverify）或先静态排查是否还有其它“原样追加到 cmdline”的 UEFI 变量通道。
