# 56 · OS7 yellow 路线交接与阶段 1 进行中状态（2026-12-19）

> 本文件是跨模型/跨会话的接续点。**背景与结论以 docs/55 为准**；本文件只记录「现在走到哪、下一步做什么、有哪些坑」。
> 设备序列号 `<serial>`，vivo X Fold3 Pro（PD2337B / V2337A），OriginOS 7 `17.3.9.2` / Android 17 / 内核 `6.1.172-android14-11-maybe-dirty`，slot `_a`，green / locked / enforcing。

---

## 0. 一句话状态

**离线工作全部完成**：OS7 基线 dump、ABL 复核、vbmeta 解析、两套 vbmeta 产物 + 重签 init_boot 构建、三重独立验证、推送到手机 `/sdcard/Download/`。
**当前状态（2026-12-19 12:2x）**：路线已按下方警告暂停；阶段 1 未执行。手机在线、临时 root 可用（`su -c id`→`u:r:ksu:s0`），所有分区与 12-19 基线一致（仅 uefivarstore 的 DataStore age/sync 字节变化，记录集合不变），未做任何写入。阶段 1 的注入方案本身已按复核修正为“root 直写 uefivarstore”（OS7 的 oem set-gpu-preemption 只接受 0/1），但因核心前提被推翻，暂不执行。
**最终形态已确定（2026-12-19 用户决定）**：采用**方案 A**；方案 B 已弃用（产物保留仅作参照，不再上机）。

> **⚠️ 2026-12-19 12:2x：路线暂停（独立复核推翻了核心前提）**
> 5 个子代理独立复核 + 模拟演练后确认：OS7 ABL 的 `ValidateVbmetaPublicKey 0x46f50` / `ValidatePartitionPublicKey 0x471dc` **只信任硬编码 OEM 公钥**（`memcmp` 相等才经 `0x48100` 置 `is_trusted=1`；getter 返回的 custom key 数据从未被读取）；custom key 仅流向 `GetCertFingerPrint 0x3ff7c` → 受信表填充 `0x40a4c`，不进入公钥信任判定。方案 A/B 的 custom-key 顶层 vbmeta 会被判不受信任 → 锁态 RED。另 `flags=1 → veritymode=disabled` 被 vivoroot 门控（`0xba80c`），不由 vbmeta flags 驱动。**结论：阶段 1–5 暂不执行；方案 A/B 产物不要上机。** 详见 docs/55 §3.1–§3.2、docs/57。

---

## 1. 已完成的离线工作（全部在 docs/55，可直接引用）

### 1.1 产物（`out/custom_key_route_os7/`，也已推到 `/sdcard/Download/`，双端哈希一致）

| 文件 | SHA-256 | 用途 |
|---|---|---|
| `avb_custom_key.bin` | `0cf876281ea7f7f1b73df33faf4b76ce1d59be878d0340551edfefe36a50bdfc` | 写入 devinfo 的公钥（520 B） |
| `vbmeta_A.img` | `4f5aee596d0cd1a6062952d2e0d5c50c3ee60422ecdf49b8a153d3cadd746cf6` | **方案 A（最终形态）**：空 descriptor + flags=1，最小探针 |
| `vbmeta_B.img` | `8eda6cb7a0e383f5f4eedd584464897dcefb9e9f06437fcbb3589555de187e1f` | **方案 B（已弃用，仅保留参照，不上机）**：6 条 OEM chain 原样 + `init_boot` chain 公钥换 custom key + flags=0 |
| `init_boot_patched_resigned.img` | `9774975456511346412034e018fcfcee573ea7b24e3786763d0040b06b9e80ad` | SukiSU 修补后用 custom key 重签的内嵌 vbmeta |

- 旧 `vbmeta_B.img`（`04a23b36…`）有缺陷：`init_boot` chain descriptor 公钥仍是 OEM key，与重签后 init_boot 内嵌公钥（custom key）不匹配 → 会 RED。已重建修正（`8eda6cb7…`），但方案 B 已弃用，产物仅作参照。
- 手机上 `/sdcard/Download/vbmeta_B.img` 是旧缺陷版，已不再使用，无需推送；上机只用 `avb_custom_key.bin`、`vbmeta_A.img`、`init_boot_patched_resigned.img`（手机上均为最新版）。
- 密钥沿用 OS6 的 `custom_key_rsa2048.pem`（与 `avb_custom_key.bin` 对应）。
- 重签验证：SukiSU 输出 `kernelsu_patched_20261219_023439.img`（sha `b4e04745…`）与重签版对比，**只改内嵌 vbmeta 831 B**（image_size 2 B + digest 32 B + 公钥 520 B + auth 块），header 与 ramdisk 逐字节不变；nbf 仍 192 对齐。
- 构建脚本 `scripts/build_custom_key_route_os7.py`（输入 `out/sukisu_patched_os7/init_boot_patched.img`）。

### 1.2 验证（三重 + 阴性对照）

1. 构建脚本自检（nbf 8 字节对齐、签名自验、chain 与 stock 逐字节比对）— 全过。
2. AOSP `third_party/avb/avbtool.py` + Git 自带 `openssl`：`extract_public_key` 与 `avb_custom_key.bin` 逐字节相同；`verify_image --key` 对 A/B/init_boot 全过；init_boot hash 覆盖 3,690,496 字节匹配。
3. 纯 `struct` 独立重解析 — 全过。
4. 阴性对照：stock vbmeta 用我们的 key 拒；SukiSU 原始输出用我们的 key 拒；SukiSU 原始输出用 OEM key 验 hash 报 `does not match digest`。

### 1.3 OS7 关键地址（docs/55 §3，已用 capstone 复核）

| 对象 | OS7 RVA |
|---|---|
| is_unlocked | `0x281d8`（16 个调用点，无一在校验链） |
| flash 锁态门 | `0x70154` → `b.eq 0x701b4`（串 @`0x82d18`） |
| custom key 分支 | `0x70208`（L"avb_custom_key" @`0x925fc`） |
| 写入函数 | `0x28e64` |
| getter | `0x290b4`（devinfo 字段 `0xb89bc` 长度 / `0xb89c0` 数据） |
| ValidateVbmetaPublicKey | `0x46f50`（**AvbOps+0x30**）；helper `0x48178`；OEM memcmp `0x470a0`（key @`0x938e0`） |
| ValidatePartitionPublicKey | `0x471dc`（AvbOps+0x70） |
| descriptor `tst x0,#7` | `0x4d72c` |
| AvbOps 表初始化 | 函数入口 `0x47e58`（`0x47e88` 只是内部第一条 adrp） |

> 更正（2026-12-19 独立复核）：两回调**只信任 OEM 公钥**；`0x48100`（置 is_trusted=1）的全部调用点只有 `0x47190`/`0x47434` 的 OEM memcmp 相等分支；受信表填充函数是 `0x40a4c`；`flags=1/2` 被 vivoroot 门控（`0x44f04`→`0xba80c`/`0xba808`），`avb_append_options` 不读 vbmeta flags。详见 docs/55 §3.1–§3.2。

---

## 2. 阶段 1 进行中的现状（最重要）

### 2.1 已确认的事实

- `uefivarstore` 现状（2026-12-19 12:0x 实测）：内容 sha `6e6396a819777dfc46e6fdc17ded7700adc35ef1be59c28ff9bd2d47ce6959ca`，与 12-19 上午基线 `3c4d5a95…` 只差 DataStore 的 age/sync/timestamp 字节，**记录集合完全相同**；解包确认 **没有 `GpuConfiguration` / `HwFenceConfiguration` / `DisplayPanelOverride`**（只有 MTC / RTCInfo / RunCycles / ConIn / ConOut / ErrOut / HwErrRecSupport）。新鲜备份在 `device_dump/os7-pre-stage1-20261219/`：`pre_uv.img`（6e6396a8…）、`pre_dv.img`（devinfo 6bb408ee…）、`pre_misc.img`（misc 0b6f5645…）。
- **OS7 的 `oem set-gpu-preemption` 只能接受参数 `0` 或 `1`，不能注入额外 cmdline token**（独立反汇编复核：handler 在 `0x721c0`，`0x72220c: cmp x0,#1; b.ne 0x72274` 且 `0x722218: and w8,#0xfe; cmp w8,#0x30` 只认单字符 `'0'/'1'`；错误串 `Set GPU HW Preemption: Invalid Argument, Value must be 1 or 0` @`0x91eed`）。`set-hw-fence-value` handler 同样只认 0/1。**原「方案 a：fastboot oem 注入」不再可行**（也不是 59/65 字符长度的问题——OS7 已把长参数直接拒绝）。
  - 附带：`oem set-gpu-preemption 1` 写出的值是 ` msm_kgsl.preempt_enable=1`（26 B），可用作**清理注入 token / 破坏后恢复**的手段（不能还原“无记录”基线，但语义安全）。
- devinfo custom key 的**分区偏移**：OS7 ABL 在 `0x28a24` 把 devinfo 分区 offset 0 起 `0xcc8` 字节读入内存 `0xb8928`，key 长度在 `+0x94`（`0xb89bc`）、数据在 `+0x98`（`0xb89c0`）；因此 Android root 回读时应读 devinfo 分区偏移 **0x94（u32 LE 长度）/ 0x98（520 B 数据）**，不要把 ABL 内存地址 `0xb89bc/0xb89c0` 当成；回读时若不符，直接 diff 基线定位。
- 设备重启后 `su` 会消失（KernelSU 临时 root）——当前 12:0x 已由用户重新触发，`su -c id` 为 `uid=0 u:r:ksu:s0`。

### 2.2 路径：只剩「root 直写 uefivarstore」一条可行

`fastboot oem set-gpu-preemption` 在 OS7 被限制为只接受 0/1，无法注入（见 2.1）。因此阶段 1 必须用 **root 把构造好的 uefivarstore 镜像写回分区**：

- 用 `vivo_unlock_NekoYuzu/src/varstore_fs.py` `unpack` 当前 `pre_uv.img`；
- 用 `set --guid 882f8c2b-9646-435f-8de5-f208ff80c1bd --name GpuConfiguration --value-file <value.bin> --table-attrs 0x7`（**必须带 `--table-attrs 0x7`**，只写 p2 的两个 bank；不带会写进 6 个 bank）；
- `value.bin` 内容 = ` msm_kgsl.preempt_enable=1 androidboot.flash.locked=0 androidboot.verifiedbootstate=orange`（**前导空格，共 90 字节**）；`varstore_fs` 会算 `recsize=align4(18+34+len)=144`（**不要用 OS4 的 `18+34+len+16` 公式**——那个公式算 94/158 等非 4 对齐记录，正是 OS4 写坏记录的根因）；
- `pack` 成 524288 B 新镜像，回读验证后 `dd` 写 `/dev/block/by-name/uefivarstore`（`bs=4096 conv=fsync`），回读 sha256 比对。
- 记录格式/DataStoreInfo 字段（age/write/actps）：`varstore_fs` 只重算 `curr_size` 与 CRC，不改 DataStoreInfo。OS4 用同一路径成功过，OS7 未验证 → 写入后必须先只读回读并验证，再重启。

### 2.3 阶段 1 的完整步骤（待执行）

1. 确认当前 root 可用（当前 su 可用）。
2. 构造注入用 uefivarstore（见 2.2），本地解包回读验证：只改 p2 两个 bank、GpuConfiguration datalen=90 / recsize=144、整文件 524288 B。
3. `adb push` 新镜像到 `/data/local/tmp/`，root `dd` 写 `/dev/block/by-name/uefivarstore`，`sha256sum` 回读应与本地新镜像一致。
4. 重启。**回系统后先看 `/proc/cmdline`**：应出现 `androidboot.flash.locked=0`、`androidboot.verifiedbootstate=orange`；此时 `getprop ro.boot.verifiedbootstate` 会是 `orange`、`ro.boot.flash.locked` 可能为 `0`（注入覆盖，**不代表真实锁态**；真实锁态看 `ro.boot.vbmeta.device_state` 或 `fastboot getvar unlocked`）。
5. `adb reboot fastboot` → fastbootd → `fastboot getvar unlocked` 应为 **`yes`**。
6. fastbootd 无害写测试：`fastboot flash misc <路径>/misc.img`（用 `device_dump/os7-baseline-20261219/misc.img` 或 `os7-pre-stage1-20261219/pre_misc.img`，sha `0b6f5645…`）应 OKAY。
7. `fastboot reboot` 回系统。
8. 失败处理：若步骤 4/5/6 任一失败，**停止，不进入阶段 2**；恢复办法（不需要 Android）：进 ABL fastboot 执行 `fastboot oem set-gpu-preemption 1`（OS7 合法，写入干净的 26 B 值，去掉两个注入 token）→ 重启确认 cmdline 无注入 token。若 ABL fastboot 都进不去，则这是未验证的最坏分支，需人工处理。
9. **清理注入（必须在阶段 4 判定 yellow 之前完成）**：fastbootd 测试通过、回系统并重新触发 root 后，用 root 把 `device_dump/os7-pre-stage1-20261219/pre_uv.img`（sha 6e6396a8…）`dd` 回 `uefivarstore`，回读 sha 一致；再重启确认 `/proc/cmdline` 无 `androidboot.flash.locked`/`androidboot.verifiedbootstate` 注入 token、`getprop` 回到 `green`/`flash.locked=1`。若不想整库回写，备选是 `fastboot oem set-gpu-preemption 1`（会留下 26 B 的 preempt 记录，无注入 token）。

**备份**：`device_dump/os7-pre-stage1-20261219/pre_uv.img`（6e6396a8…）、`pre_dv.img`（devinfo 6bb408ee…）、`pre_misc.img`（misc 0b6f5645…）；`device_dump/os7-baseline-20261219/misc.img` 与 `pre_misc.img` 同哈希。

---

## 3. 阶段 2–5 的完整路线（docs/55 §7 的精编）

### 阶段 2 · 解锁窗口（需要用户确认重启）
1. 确认 misc 无 `bootonce-bootloader` 残留（当前 misc sha `0b6f5645…`，全零开头，无 BCB；已核实）。
2. root 读 `/dev/block/by-name/devinfo`（4096 B）→ 改 `0x0d=1`、`0x0e=1` → 写回 → 回读确认 `0x0d=0x0e=1`、`0x0f=1`、`0x90=1`，其余字节不变。
3. 重启 → ABL 拒绝启动 Android（`device is unlock, do not allow boot!`），停 ABL fastboot；`fastboot getvar unlocked` = `yes`。
4. **停止点**：若重启后没有停在 ABL fastboot（进了系统/recovery）、或 `getvar unlocked != yes`、或 devinfo 回读不符 → 停止，不进入阶段 3/4。

### 阶段 3 · 只写 custom key
1. （在解锁窗口的 ABL fastboot 下）`fastboot flash avb_custom_key out/custom_key_route_os7/avb_custom_key.bin` → OKAY（sha 应为 `0cf87628…`）。
2. **锁前无法回读**：解锁无票据时 ABL 拒绝启动 Android（无 root），fastbootd 也不提供 adb/root shell；因此「进 fastbootd → root 读 devinfo」不可执行。key 的落盘与持久性验证只能**推迟到阶段 5 回锁进系统后用 root 读 devinfo 分区偏移 0x94（长度）/0x98（数据）**。这是对 docs/52「步骤 3 不得回锁」门禁的明确豁免/偏差，需用户确认接受。
3. **停止点**：flash 失败/回执非 OKAY → 停止，不进入阶段 4。

### 阶段 4 · 方案 A（最小探针，核心未知；已确认为最终形态）
0. 确认阶段 1 的注入已清理（uefivarstore 里无 `androidboot.flash.locked=0` / `androidboot.verifiedbootstate=orange` token），否则回锁后的属性会被注入覆盖、无法判定 yellow。
1. （在解锁窗口的 ABL fastboot 下）`fastboot flash vbmeta_a out/custom_key_route_os7/vbmeta_A.img`（sha `4f5aee59…`）、`fastboot flash init_boot_a out/custom_key_route_os7/init_boot_patched_resigned.img`（sha `97749754…`）；flash 回执必须 OKAY。
2. **没有「保持解锁态重启验证产物」这一步**：devinfo 解锁位=1 且无票据时 ABL 在 `check_device_unlock_auth` 阶段就拒绝启动 Android，必停在 fastboot，走不到 AVB 校验；产物合法性由离线三重验证保证。
3. 回锁：解锁窗口里没有 Android/root，不能写 devinfo；只能 `fastboot vivo_bsp lock_vivo`。
4. **回锁后、重启前**：`fastboot getvar unlocked` 应变为 `no`、`fastboot getvar current-slot` 应为 `a`；任一不符 → 停止，不重启。
5. `fastboot reboot` → 观测：
   - **`ro.boot.verifiedbootstate=yellow` + `flash.locked=1` + `vbmeta.device_state=locked` + 进系统 + root（KernelSU）可用** → 核心未知解决，进阶段 5；
   - **red / device is corrupt** → 停止，不叠加变量（OS6 实测 RED 时 fastbootd/recovery 被 AVB 阻断，阶段 1 的 uefivarstore 注入在 RED 场景不提供回刷；锁定 ABL fastboot 不能刷写 → 恢复只剩官方售后）；
   - 黑屏 → 长按电源 ≥10 秒强制重启，再尝试电源+音量上进入 Fastboot；若仍不可用则按 RED 失败处理。

### 阶段 5 · 方案 A 持久性验证与收尾（方案 B 已弃用）
阶段 4 yellow + root 通过后即进入本阶段；不再切方案 B（`vbmeta_B.img` 保留仅作参照）。
1. 进系统后用 root 读 `/dev/block/by-name/devinfo`：确认 `0x00..0x0c` 魔数 `ANDROID-BOOT!`、`0x0d=0x0e=0`、`0x0f=1`、`0x90=1`、`0x94` 的 u32 LE 长度 == 520、`dev[0x98:0x98+520]` == `avb_custom_key.bin`（sha `0cf87628…`）——同时验证 `lock_vivo` 未清 key。若 `0x94/0x98` 不符，直接 diff `pre_dv.img` 定位。
2. 回读分区哈希确认刷写内容：`vbmeta_a` 分区前 8192 B == `vbmeta_A.img`（分区 sha 应为 `99397e23…`，若 fs 侧写的是 8192 B 则余下 57344 B 应全零）；`init_boot_a` 分区 sha == `97749754…`。
3. **连续 3 次正常重启**，每次确认 `verifiedbootstate=yellow`、`flash.locked=1`、root 可用。
4. 确认 uefivarstore 干净（无 `GpuConfiguration` 注入 token；若用了 `oem set-gpu-preemption 1` 清理则只是 26 B 的 preempt 记录，可在 root 下用 `varstore_fs.py del --table-attrs 0x7` 删除或回写 `pre_uv.img` 精确恢复），再重启 1 次确认仍 yellow + root。
5. 记录 `devinfo`、`vbmeta_a`、`init_boot_a`、`uefivarstore` 的最终哈希与启动状态，作为完成基线写入文档。

---

## 4. 本轮问答记录：`lock_vivo` vs 直接写 devinfo（已答复用户）

- 两者都清 devinfo `0x0d/0x0e`，但 `lock_vivo` 还会走 unlock auth 清理路径（`0xa8d60`，触及 `secure` 分区相关），而直接写 devinfo 只改 2 字节、变量最少。
- **修正**：解锁窗口（devinfo 解锁位=1 且无票据）里设备停在 ABL fastboot，没有 Android、没有 root，不能直接写 devinfo；只能 `fastboot vivo_bsp lock_vivo`。**注意**：历史上 `fastboot flash devinfo devinfo.before.img` 可行，但 stock devinfo 镜像里不含 custom key（key 位于分区 offset 0x94/0x98），整分区回写会清掉 key——所以不能用 flash stock devinfo 回锁。
- 代码里 `lock_vivo` 范围内未见对 custom key 字段（OS7 `0xb89bc/0xb89c0`）的引用：OS7 全镜像只有 getter（`0x290c4`）引用 `0xb89bc`；**推测不清 key，但无真机回读证据**。
- 因此：回锁统一用 `vivo_bsp lock_vivo`；key 是否被保留，在阶段 4 回锁重启进系统后（持久性验证第 1 步）用 root 回读 devinfo 验证（若 RED 则读不到）。

---

## 5. 红线与注意事项

1. **阶段 1 的 fastbootd 通道没验证 `unlocked: yes` 之前，不进入阶段 2/4**。
2. 阶段 4 出 red 不叠加变量。**注意：OS6 实测 RED 时 fastbootd/recovery 被 AVB 阻断，阶段 1 的 uefivarstore 注入在 RED 场景下不提供回刷；锁定 ABL fastboot 不能刷写 → RED 后恢复只剩官方售后。** 这是阶段 4 必须提前接受的残余风险。
3. 所有写操作前用 `device_dump/os7-baseline-20261219/` 下的对应 stock 镜像，写后回读比对。
4. 设备当前 slot a；slot b 是升级前的 OS6 完整镜像（vbmeta_b sha `3b3bbe33…`），但**不能假设它能回退**（上次 RED 就没有自动回退）。
5. 手机重启后 `su` 会消失（KernelSU 临时 root），需要用户手动重新触发；`adb`/`fastboot` 使用 platform-tools（路径按本机调整）。
6. `uefivarstore` 的 PTBL 格式解析用 `vivo_unlock_NekoYuzu/src/varstore_fs.py`（unpack/pack），GpuConfiguration 的 GUID `882f8c2b-9646-435f-8de5-f208ff80c1bd`；**必须带 `--table-attrs 0x7`**（只改 p2）；recsize 用 `align4(18+34+len(val))`（90 B → 144），**不要用 `18+34+len(val)+16`**。
7. 文档引用：docs/55 是本轮全部离线结论的权威记录；docs/52 是五步严格路线；docs/53 是目标定义（最终目标是跨重启稳定 root，yellow 是路线/状态证据）。
8. 方案 A 的定性：顶层无 descriptor + flags=1 → ABL 不校验任何分区、`androidboot.veritymode=disabled`。**已确认为最终形态保留**（2026-12-19 用户决定），代价是失去 ABL 层分区校验与用户态 dm-verity；方案 B 已弃用。
9. **与 docs/52 的偏差（需用户明确确认）**：用户 2026-12-19 决定采用方案 A（同时改顶层 descriptor/flags/签名 + 刷 patched init_boot），与 docs/52 步骤 4「OEM 7 条 chain + flags=0 + 单变量」规则不同；且阶段 3 无法在锁前回读 key（阶段 3 门禁被推迟到阶段 4 之后）。docs/52 的这两条规则在本轮被用户决定覆盖/豁免，需在此记录确认。
10. **RED 风险**：阶段 4 若 RED，锁定 ABL fastboot 不可刷写、fastbootd/recovery 被 AVB 阻断，唯一恢复途径是官方售后（已实测一次）；slot b 虽为旧 OS6 但未验证可自动回退。此风险需用户明确接受后才能执行阶段 4。
11. OS7 `secure.img` 不再是全 0（154 个非零字节，始于 0x2420，含 `SLPv1…` 与 `vtrust-guard.vivo.com.cn`；前 0x400 仍全 0），不影响 unlock2 读取的前 0x400 判定。
