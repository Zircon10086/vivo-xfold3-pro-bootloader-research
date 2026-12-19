# 51 · Yellow/custom-key RED 后果核对（AVB 结构、ABL 代码、锁态路径）

> 2026-12-17。只读离线核对，未连接设备、未改分区。对象：OS6 `PD2337B_A_16.2.18.6.W10` 的 `out/abl-os6/pe_fv0__48_lz_0__78_1c.efi`（SHA256 `8fc276af…`）、OS6 `out/images/os6/`、`out/custom_key_route_os6/`、`device_dump/os6-baseline-20261217/`。
>
> 地址均为 ABL PE 的 RVA（下同）。**核心新发现见 §2、§3：新顶层 vbmeta 的 `init_boot` hash descriptor 的 `num_bytes_following` 是 189，不是 8 字节对齐；ABL 通用 descriptor 校验器在 0x4bc6c 用 `tst x0,#7` 直接拒绝。** 这是确定的、由「chain→hash」重建过程引入的结构缺陷，不是 yellow 机制本身的判定。

---

## 0. 结论摘要（按证据强度分层）

1. **已证实（产物结构）**：新顶层 `vbmeta_new.img` 的 `init_boot` hash descriptor 的 `num_bytes_following`（nbf）为 `0xbd` = 189，**未按 8 字节对齐**。OEM 所有 stock descriptor 的 nbf 都是 8 的倍数；同一个新 vbmeta 的 `boot` hash nbf=184（对齐），五条 chain 的 nbf 也都是 4 位数/8 的倍数。**唯一不合格的是 `init_boot` hash。**
2. **已证实（ABL 代码）**：ABL 的通用 descriptor 校验器 `0x4bb48` 在 `0x4bc6c` 对 descriptor 的 nbf 执行 `tst x0,#7`；不整除即打印错误并返回失败。`init_boot` hash 校验器 `0x4c99c` 一开始就调它；`avb_slot_verify` 的 descriptor 循环在 `0x48648` 调 hash 校验器。因此该 descriptor 在当前 ABL 上**必然校验失败**。
3. **强推测（因果）**：在顶层 vbmeta 的公钥/签名校验通过之后，descriptor 循环走到 `init_boot` 就会因 nbf 未对齐而失败，足以产生 `Your device is corrupt. It can't be trusted and will not boot.`。也就是说，**这次 RED 最可能先是「这次构建出的 hash descriptor 不合法」，而不是「custom key 机制被 vivo 判死」**。
4. **未知（仍需运行时证据）**：没有 `logfs`/UEFI 日志，也没有锁后 devinfo 回读，无法确认顶层 custom key 是否已经先一步被接受（`ValidateVbmetaPublicKey`/`UserKey` 路径）；如果它在 descriptor 循环之前失败，RED 也成立。两条路径**都可能**导致这次 RED，但 §2 的 nbf 缺陷是**已验证的、充分的**失败点，之前并未识别。
5. **旧结论修正**：`docs/50` 所说「保留重签后的 embedded vbmeta 无副作用」**不成立为已证结论**；`docs/50` 的 `boot_patched_resigned.img` / `boot hash 38,436,864` 与最终产物不一致（最终为 stock boot 37,842,944，且实际 flash 未包含 boot）；`docs/49` 把 `0x1f754` 称作「自定义密钥 digest 路径」不准确——实际 digest 路径是 `0x3f3d0`，`0x1f754` 是 deinfo 内公钥表查找；`docs/50` 的「设备端 libavb 自洽校验全过」只调了 `avb_vbmeta_image_verify`，**没有执行 descriptor 校验**，所以漏掉了本缺陷。
6. **对 yellow 路线判断的影响**：这次 RED 不能再作为「先验机制被 falsify」的干净证据；本次产物至少有一个确定的、会导致 RED 的 descriptor 缺陷。**custom key / yellow 是否在锁态可用仍未被验证**，但「已验证的失败」发生在构建的 hash descriptor 上。此前把机制概率压低的依据应重新评估；是否重试仍取决于用户对售后/变砖风险的权衡。

---

## 1. Task 1/2：原厂顶层 vbmeta 与 7 条 chain descriptor（已证实）

原厂 `out/images/os6/vbmeta.img`（8192 B，SHA256 `cd5148ff…`）与设备 `vbmeta_b.img` 前 8192 B 一致，设备分区剩余 57344 B 全零（`docs/50` §2）。

顶层 header：alg=1（SHA256_RSA2048），auth=0x140，aux=0x1340，public_key_offset=0x1108，public_key_len=0x208，rollback_index=0，rollback_index_location=0，flags=0，descriptor_offset=0，descriptor_size=0x1108。

顶层 public key 的 SHA-256：`4bdf3ccd984613cd7265bcccfa43755fb961db5e6e19c5686e5a7a4d2b594b87`。

7 条 chain descriptor（tag=4；key_len 均为 0x208=520；flags 均为 0；**7 条的公钥全部等于同一个 OEM 公钥 4bdf…**）：

| # | 分区名 | rollback_index_location | key SHA256 | 下级分区文件/位置 | 下级内嵌 vbmeta 公钥 | 下级 rollback_index | 匹配 |
|---|---|---:|---|---|---|---:|---|
| 1 | boot | 1 | 4bdf… | boot.img；footer orig 37,842,944；vbmeta_offset 37,842,944；size 1792 | 4bdf… | 0 | 与 chain key 一致 |
| 2 | dtbo | 4 | 4bdf… | dtbo.img；footer orig 7,228,349；vbmeta_offset 7,229,440；size 1472 | 4bdf… | 0 | 一致 |
| 3 | init_boot | 0x12 (18) | 4bdf… | init_boot.img；footer orig 2,461,696；vbmeta_offset 2,461,696；size 1664 | 4bdf… | 0 | 一致 |
| 4 | pvmfw | 0x13 (19) | 4bdf… | pvmfw.img；footer orig 774,144；vbmeta_offset 774,144；size 1472 | 4bdf… | 0 | 一致 |
| 5 | recovery | 2 | 4bdf… | recovery.img；footer orig 59,920,384；vbmeta_offset 59,920,384；size 1984 | 4bdf… | 0 | 一致 |
| 6 | vbmeta_system | 0xa (10) | 4bdf… | vbmeta_system.img（8192 B，无 footer，直接 AVB0）；顶层 key | 4bdf… | 0 | 一致 |
| 7 | vendor_boot | 0xb (11) | 4bdf… | vendor_boot.img；footer orig 46,415,872；vbmeta_offset 46,415,872；size 1600 | 4bdf… | 0 | 一致 |

说明：

- **已证实**：OEM 不是「每个分区一把不同的 key」；顶层、7 条 chain、所有下级内嵌 vbmeta 的 public key 都是同一把 520 B 公钥（4bdf…）。ABL 里另有同一把公钥的硬编码副本在 `0x8ddb0`（见 §5）。这是本机 OEM 的关键设计事实。
- **已证实**：下级内嵌 vbmeta 的头里 `rollback_index_location` 为 0，而 chain descriptor 的 location 为 1/4/0x12/…。这不矛盾：对 chain partition，父级 chain descriptor 的 `rollback_index_location` 决定该下级 vbmeta 的 rollback 存储位置；下级 header 的 location 字段在这个用途上不是父级值。
- **已证实**：所有 stock chain descriptor 的 nbf 都是 8 的倍数（boot 600、dtbo 600、init_boot 608、pvmfw 608、recovery 608、vbmeta_system 616、vendor_boot 608）。**stock init_boot 内嵌 vbmeta 的 hash descriptor 的 nbf 是 192（0xc0）**，它的精确 body 长度是 116+9+32+32=189，即 OEM 在 nbf 里计入了 3 字节 padding。这条是 §2 缺陷的对照基准。
- **强推测**：这 7 条是 AOSP AVB 的 chain partition；在本机，顶层之外的每个 chain 都使用同一 OEM key 和各自 rollback location，因此「把某个分区的 chain descriptor 替换成 hash descriptor」并不是只换一个签名对象，而是同时去掉该分区的下级 vbmeta 信任、chain key 和 rollback location。

---

## 2. Task 3：Chain→Hash 的实质差异（含新发现）

### 2.1 实际改动对照（已证实）

| 分区 | stock descriptor | 实验顶层 descriptor | 关键差异 |
|---|---|---|---|
| boot | chain，loc=1，key=OEM | hash，img_size=0x2417000=37,842,944，sha256，salt 32，digest 32，flags=0 | 顶层不再加载/校验 boot 内嵌 vbmeta；boot 本身是 stock 镜像（未 patch），其 footer/vbmeta 仍是 OEM 4bdf… |
| init_boot | chain，loc=0x12，key=OEM | hash，img_size=0x2ea000=3,055,616，sha256，salt 32，digest 32，flags=0 | 顶层不再加载/校验 init_boot 内嵌 vbmeta；init_boot 是 patched 镜像，其内嵌 vbmeta 已用 custom key 重签（0cf8…） |
| dtbo | chain，loc=4，OEM | chain，原样 | 无变化 |
| pvmfw | chain，loc=0x13，OEM | chain，原样 | 无变化 |
| recovery | chain，loc=2，OEM | chain，原样 | 无变化 |
| vbmeta_system | chain，loc=0xa，OEM | chain，原样 | 无变化 |
| vendor_boot | chain，loc=0xb，OEM | chain，原样 | 无变化 |

顶层：header flags 0→1，descriptor_size 0x1108→0xdc8，public key/signature 换为 custom key（`0cf87628…`）；auth/aux/rollback 值未变；顶层 rollback_index=0/location=0 未变。

新顶层 hash descriptor 的实际校验值：

- `boot`：image_size 37,842,944；salt 32；digest `365ade65959af01a…`；对 stock `boot.img` 前 37,842,944 B 计算 SHA-256(salt||payload) **匹配**。
- `init_boot`：image_size 3,055,616；digest `c794a6c385702eac…`；对 `init_boot_patched_resigned.img` 前 3,055,616 B 计算 **匹配**。
- 这两个 image_size 恰好等于文件 AVB footer 的 `orig` 起点；**hash 只覆盖 payload，不覆盖 footer 里的内嵌 vbmeta**（AVB hash descriptor 的语义）。

### 2.2 新发现的确定性结构缺陷：`init_boot` hash 的 nbf 未对齐（已证实）

- 新顶层 `vbmeta_new.img` 的 descriptor 列表（解析结果）：
  - `boot` hash：offset 0x240，nbf 0xb8=184（8 的倍数）→ 合法。
  - `dtbo` chain：nbf 0x258=600（8 的倍数）→ 合法。
  - `init_boot` hash：offset 0x570，**nbf 0xbd=189（不是 8 的倍数）** → **非法**。
  - `pvmfw` chain nbf 608；`recovery` chain nbf 608；`vbmeta_system` chain nbf 616；`vendor_boot` chain nbf 608：全部是 8 的倍数。
- 对照 OEM：stock 顶层所有 descriptor nbf 都是 8 的倍数；stock `init_boot` 内嵌 hash descriptor nbf 是 **0xc0=192**（body 精确 189 + 3 字节 padding）；stock `boot` 内嵌 hash nbf 184（已经对齐）。**OEM 的规则是 nbf 向上取整到 8 的倍数，并在 descriptor 内保留 padding。**
- 生成脚本的根因：`scripts/build_custom_key_route_os6.py` 第 186–190 行：
  - `body_len = 116 + pnl + len(salt) + len(digest)`
  - `nbf2 = body_len`（未向上取整到 8）
  - `total = 16 + ((nbf2 + 7) & ~7)`（只把**读取偏移**取整，没有把 nbf 字段取整）
  - `struct.pack_into(">QQ", chunk, 0, 2, nbf2)`（写入的是未对齐的 189）
  - `boot` 的 body_len 正好 184，所以偶然合法；`init_boot` 是 189，于是唯一暴露。
- ABL 的拒绝路径（已证实）：
  - `avb_slot_verify`（函数入口 `0x47b18`）的 descriptor 循环在 `0x48558` 按 descriptor tag 分派；tag 2（hash）分支在 `0x48634`，于 `0x48648` 调 `0x4c99c`。
  - `0x4c99c` 是 hash descriptor 校验/byteswap 例程；它在 `0x4c9e0` 调通用 descriptor 校验器 `0x4bb48`。
  - `0x4bb48` 读取 descriptor 头部；在 `0x4bc6c` 有 **`tst x0, #7`**（其中 x0 是 byteswap 后的 `num_bytes_following`）；不整除则走错误路径，函数返回 0（失败）。`0x4bc78` 是成功继续，`0x4bc7c` 是错误日志路径。
  - `0x4c99c` 在 `0x4c9e4` 检查 `0x4bb48` 的返回值；为 0 就返回失败。descriptor 循环随即失败。
- **已证实**：这是 AOSP libavb 的通用 descriptor 约束（`num_bytes_following` 必须 8 字节对齐），不是只看 `tag==2` 的厂家策略。**stock 的 nbf 全部对齐**，因此 OEM 通过；新 `init_boot` hash 的 189 在 ABL 上必然失败。PC 侧静态解析与设备端 `verify_vbmeta` 只检查了顶层签名/哈希（未调 descriptor 遍历），所以没抓住它；`docs/50` 的「libavb 自洽校验全过」对 descriptor 校验是**覆盖缺口**。

**因果强度**：

- **已证实**：`vbmeta_new.img` 以当前 ABL 的 descriptor 校验规则是不合法的；失败点确定在 `init_boot` hash descriptor 的 nbf。
- **强推测**：如果顶层公钥/签名校验先通过（custom key 被接受），`init_boot` 的 hash 校验必然失败，产生 RED。它足以单独解释 RED。
- **未知**：顶层 custom key 是否在锁态实际被接受（见 §5–§7）；如果它在 descriptor 循环之前失败，RED 也由它产生，nbf 缺陷不会走到。**没有日志/devinfo 回读，不能判断实际先撞到哪一关；但 nbf 缺陷是本次产物中唯一已验证的非法 descriptor，且是此前未识别的明确原因。**

### 2.3 Chain→Hash 去掉的信任关系（已证实）

- 对 stock 的 boot/init_boot：顶层 chain descriptor 指向内嵌 vbmeta（OEM key 4bdf…），由它再校验 payload 的 hash；**下级 vbmeta 的公钥锚定在顶层 chain descriptor**。
- 对新顶层：boot/init_boot 只剩 hash descriptor；`avb_slot_verify` 只按 payload 做 hash，不加载、不校验其内嵌 vbmeta。其内嵌 vbmeta 的签名公钥不再受顶层 chain 约束。
- 对 `init_boot`：内嵌 vbmeta 已被重签为 custom key（0cf8…），但顶层已经没有它的 chain descriptor；若 OEM boot 流程（`avb_slot_verify` 之外）仍会解析/校验 init_boot 的 AVB footer/vbmeta，按 OEM 硬编码公钥或按「原 chain descriptor 的 key」去验，就会与 custom key 不符。**是否真有这种独立校验，本次没有找到证据，标未知**；但这是 chain→hash 改动带来的**第二个**具体风险。
- 对 `boot`：boot 本身是 stock 镜像，其内嵌 vbmeta 仍是 OEM 4bdf…；即使有独立校验，boot 公钥不会像 init_boot 那样不匹配。但 **boot 的 chain→hash 改动是不必要的**：boot 没打 patch，本来保留 OEM chain descriptor 即可。它引入了一个额外的、「顶层不再加载 boot 内嵌 vbmeta」的变化。
- **已证实**：stock 顶层 chain descriptor 的 boot/init_boot rollback location 1/0x12 及 OEM 公钥都随 chain descriptor 一起消失；hash descriptor 没有 rollback index location。顶层的 boot/init_boot rollback 校验因此被移除；这是安全回归，不是必然的 RED 原因（除非 OEM 额外要求 chain/rollback）。

### 2.4 ABL 是否支持顶层 hash descriptor（已证实）

- `0x47b18` 的 `avb_slot_verify` descriptor 循环按 tag 分派（`0x48558` 用 tag−1 做 switch）：
  - tag 1 hashtree：`0x48580` 分支；
  - tag 2 hash：`0x48634` 分支，调 `0x4c99c`；
  - tag 3 kernel cmdline：`0x486e8` 分支，调 `0x4cd88`；
  - tag 4 chain：`0x487c8` 分支，调 `0x4cfe0`。
- **已证实**：ABL 同时实现了 hash 和 chain 两种 descriptor 的处理；**顶层用 hash 替 chain 不是「ABL 不认识类型」**。hash 分支会加载分区并校验 payload hash；chain 分支才会加载下级 vbmeta。descriptor 循环里没有对 `boot`/`init_boot` 的按名字特判（hash 分支里的 `"sha1"`/`"sha256"` 是对算法字符串的比较）。
- **强推测**：`init_boot` 的 hash 类型本身是可被识别的；这次失败主要是因为**这个 hash descriptor 的 nbf 未对齐**，而不是 tag 2 被拒绝。
- **未知**：`avb_slot_verify` 之外的 OEM boot/GKI 代码是否会单独校验 boot/init_boot 的 AVB footer/vbmeta；如果会，则 init_boot 的 custom-key 重签是第二处不一致，但本次没有定位到这样的代码。**不要把「没有找到」当成「不存在」。**

### 2.5 结论（Task 3）

**已证实**：你确实把 boot/init_boot 从 chain 校验改成了 hash 校验；这去掉了下级 vbmeta 的 chain 信任，boot 的改动是不必要的。**已证实**：ABL 的通用 AVB 层支持 hash，type 本身不是问题；**但脚本生成的新 `init_boot` hash descriptor 的 `num_bytes_following` 是 189，没有按 8 字节对齐，而 ABL 的通用 descriptor 校验器会拒绝它。** 这是目前最强的、确定的结构缺陷，并且正好由「chain→hash」重建引入。**强推测**：若顶层 custom key 被接受，RED 由它直接产生；**未知**：custom key 是否先失败、以及 OEM 是否有独立的 embedded-vbmeta 校验。**旧 `docs/50` 的「无副作用」不能作为已证结论**；boot_patched 的旧记录也已过时（见 §9）。

---

## 3. Task 4：Header / Authentication Block / Auxiliary Block / 签名 / 公钥

| 项 | stock `vbmeta.img` | 实验 `vbmeta_new.img` | 结论 |
|---|---|---|---|
| header 大小 / 版本 | 256 / 1.0 | 256 / 1.0 | 相同 |
| auth size | 0x140 (320) | 0x140 | 相同 |
| aux size | 0x1340 (4928) | 0x1340 | 相同 |
| algorithm | 1 (SHA256_RSA2048) | 1 | 相同 |
| hash offset/size | 0/32 | 0/32 | 相同 |
| signature offset/size | 0x20/0x100 | 0x20/0x100 | 相同 |
| public_key_offset/len | 0x1108 / 0x208 | 0x1108 / 0x208 | 相同 |
| public_key_metadata | 0 字节 | 0 字节 | 相同 |
| descriptor_offset/size | 0 / 0x1108 | 0 / 0xdc8 | 描述符减少；public key 仍在 0x1108，0xdc8..0x1108 为零填充 |
| rollback_index | 0 | 0 | 相同 |
| rollback_index_location | 0 | 0 | 相同 |
| header flags | 0 | 1 | 仅此处改变（见 §4） |
| release string | avbtool 1.3.0 | avbtool 1.3.0 | 相同 |
| signature | OEM RSA2048 | custom RSA2048 | 重新签名 |
| public key | OEM 4bdf… | custom 0cf8…（与 avb_custom_key.bin 一致） | 替换 |
| image size | 8192 | 8192 | 相同 |

- **已证实**：顶层 header、auth、aux、签名、公钥的**整体布局自洽**；签名覆盖 header+aux；公钥 blob 与 `avb_custom_key.bin`（520 B，SHA256 `0cf87628…`）逐字节一致；descriptor 块不越界、不与公钥重叠；新块尾 0xdc8 到 public key 0x1108 之间是零填充（AOSP AVB 允许 descriptor 区尾到 public key 之间的 gap，public_key_offset 固定）。
- **已证实**：新顶层 descriptor 遍历到 0xdc8；`boot` hash 的 image_size/digest 对 stock boot 匹配；`init_boot` hash 对 patched init_boot 匹配（见 §2.1）。**但 descriptor 的 nbf 对齐校验不通过**（§2.2）。因此：**「签名/哈希自洽」不等于「整个 vbmeta 合法」**。
- **已证实**：设备端 `out/verify_vbmeta` 调的是 `avb_vbmeta_image_verify`（header+签名+公钥逻辑），**没有**走 descriptor 遍历，也没有走 `avb_slot_verify`/OEM 公钥校验；所以 `docs/50` 的 `verify=0` 不能证明 bootloader 会接受这个 vbmeta。PC 侧解析器也只按 `nbf` 取对齐后的下一项，没有把 nbf 对齐本身当失败条件。
- **已证实**：ABL 里硬编码了一份 **stock 顶层公钥**（520 B，SHA256 4bdf…）在 `0x8ddb0`；`ValidateVbmetaPublicKey`（0x45b0c）会拿输入的 vbmeta 公钥与它比较。新顶层公钥是 custom 0cf8…，**不等于**这个硬编码 OEM key；所以 custom 顶层不能走 "OEM thing default" 路径，必须走 custom/user key 路径（§5）。
- **强推测**：如果 `ValidateVbmetaPublicKey` 的 custom/user key 路径判定 custom key 为 trusted，签名校验通过；之后 descriptor 循环在 `init_boot` hash 的 nbf 处失败。**已证实**这条 nbf 失败路径存在；**未知**实际是否先失败在公钥校验。

---

## 4. Task 5：Header Flags 与 Chain/Hash Descriptor Flags

- **已证实**：
  - 顶层 header flags（偏移 0x78）：stock 0，实验 1；`HASHTREE_DISABLED = 1`，`VERIFICATION_DISABLED = 2`。实验只置了 bit 0。
  - chain descriptor 的 flags（body 偏移 12）：stock 全部 0；实验保留的 5 条 chain 也全部 0。
  - hash descriptor 的 flags（hash body 偏移 48）：实验的 boot/init_boot 都是 0。
  - **三者是不同字段**：header flags 是顶层 vbmeta 的头；chain descriptor flags 是每条 chain 的 body；hash descriptor flags 是每条 hash 的 body。本次没有把 header 的 bit 写进 descriptor flags，也没有把 descriptor flags 改成 1。
- **已证实（代码）**：descriptor 循环（`0x47b18` 内）按 tag 分派，hash/chain 分支仍被处理；hash/chain 分支里没有对 header flags 的 bit 测试，只有 hashtree（tag 1）分支涉及 hashtree 算法/处理。`HASHTREE_DISABLED` 按 AOSP libavb 语义只影响 hashtree/dm-verity；**不会跳过 hash 或 chain descriptor 的校验**。本顶层不含 hashtree descriptor，所以这个 bit 对本次顶层 hash/chain 的校验没有“跳过”作用。
- **强推测**：`VERIFICATION_DISABLED`（bit 1，值 2）在 AOSP libavb 中才会跳过 descriptor 校验；本次 flags=1，没有置 bit 1。因此即使按 AOSP 语义，本次也不是「verification disabled」。
- **未知/未定位**：本次没有把 OS6 ABL 中 `VERIFICATION_DISABLED` 的精确分支定位到单条指令；上述 bit=2 的行为是依据 `avb_slot_verify.c`（ABL 内嵌路径字符串在 0x7de2a）的 AOSP 语义与 `docs/48` 的 OS4 结论，标为强推测。它**不适用于**本次 flags=1 的失败。 
- **结论**：**header flags=1 和 chain/hash descriptor flags=0 都不是本次已证实的失败点**；它们不能解释一个「顶层签名有效、hash 内容匹配」的 vbmeta 在 descriptor 校验中的失败。flags 最多是未知的 OEM 锁态策略因素（弱推测），而 §2 的 nbf 缺陷是确定的结构错误。**不要用 `HASHTREE_DISABLED` 解释这次 RED。**

---

## 5. Task 6：自定义密钥、GetUserKey、Trusted Public Key Table 的调用关系（OS6）

### 5.1 写入路径

| 步骤 | 地址 | 证据/行为 | 锁态 |
|---|---|---|---|
| fastboot `flash avb_custom_key` handler | 0x6bb… 区域；锁门 `0x6bc98`；custom 分支 `0x6bd54`；写调用 `0x6bdec` | lock 检查 `0x6bc98` 调 `0x1e94c`；`0x6bde4` 准备参数，`0x6bdec` 调 `0x1f46c`；失败串 "Flashing avb_custom_key failed" | **写路径要求已解锁** |
| 写入函数 `0x1f46c` | 0x1f46c | 先调 `0x1fce4` 检查 devinfo valid（0xb1370 字节）；len ≤0x800；拷贝到 devinfo `0xb1378+0x98`（=0xb1410）；长度写到 `0xb1378+0x94`（=0xb140c）；调 `0xbc6c(w0=1, x1=0xb1378, w2=0xcc8)` 落盘 | 函数内**无** `is_unlocked` 调用；锁门只在 handler |
| devinfo 字段 | 0xb140c（长度）/0xb1410（520 B key） | 与 flash handler/写入函数/xref 一致 | — |
| 写入后唯一引用 | 0xb140c 的直接 xref 只有 getter `0x1f6d4`；写函数用 x20+0x94/0x98 | 没有在 lock_vivo/clear-auth 里发现对这两个字段的引用 | **强推测：lock_vivo 不清 custom key**；无锁后 devinfo 回读，实际持久性仍未设备验证 |

### 5.2 读取路径

| 组件 | 地址 | 证据/行为 |
|---|---|---|
| `GetUserKey` getter | 0x1f6c4 | 调 `0x1fce4` 检查字节 `[0xb1370]`（DeviceInfo valid）；成功则 `*out_ptr=0xb1410`、`*out_len=[0xb140c]`；失败返回 0x13；失败日志在 0x1f734（串 0x7e33e "GetUserKey DeviceInfo not initalized"） |
| getter 调用者 | 0x3f428（在 `0x3f3d0` 内）、0x46d3c（在 `0x46d34` 内） | 均为间接/handler 路径；getter 无 `is_unlocked` |
| helper | 0x46d34 | 极小函数：设 x0/x1 栈输出，尾调 0x1f6c4；被 `0x45b0c`/`0x45d98` 调用于 0x45b8c/0x45e20 |
| `ValidateVbmetaPublicKey` | 0x45b0c | 调 0x46d34；将输入的 public key 与 `0x8ddb0` 的硬编码 OEM key 比较；若相等走 OEM 默认（"Use OEM thing default!" 0x851c1）；非 OEM 走 custom/user key 分支；无 `is_unlocked`；字符串 "ValidateVbmetaPublicKey OutIsTrusted/UserKey" 在 0x45d30 |
| `ValidatePartitionPublicKey` | 0x45d98 | 调 0x46d34；日志在 0x45e04/0x45fd4；无 `is_unlocked`；用于 chain partition 公钥校验的 **强推测**（函数名与调用关系） |
| 自定义 key digest | 0x3f3d0 | 被 `0x3fea4` 在 0x40014 调用；函数内 0x3f428 调 getter；输出摘要到 0x100 缓冲（按项目既有分析为 SHA-256，本次未逐指令重证）；**是 custom key digest 路径**（对 0x3fea4 的 index==0 分支） |
| Trusted Public Key Table fill | 0x3fea4 | 被 `0x402c8` 与 `0x41ed0` 调用；表基址 `0x9ac80 + idx*0x578`；在 +0x460 写 digest hex（0x3f3d0 的 0x100 输出经 hex 编码）；写长度字段 +0x570；无 `is_unlocked` |
| 另一张 devinfo 公钥表 | 0x1f754 | 被 `0x4683c` 在 0x4688c 调用；表基址 0xb1370+0x9a0（8 条 ×0x5e），按 type/len/key 查表；**不是** SHA-256 的 custom key digest；其精确 OEM 用途未完全解析（强推测：devinfo 公钥/白名单查找） |
| `read_is_device_unlocked` AVB ops | 0x46274 | 调 0x46bd4 后，若出参非空，调 `0x1e94c` 并把结果写入 `*out_is_unlocked`，返回 0；这是 AVB 库获取 **锁态** 的 ops，不是 custom key 校验门 |

### 5.3 关键判断

- **已证实（代码）**：custom key 的完整路径存在：devinfo 写入 → getter 读取 → digest 0x3f3d0 → trusted table fill 0x3fea4 / 0x9ac80；同时 `ValidateVbmetaPublicKey` 直接调 getter，并将其与硬编码 OEM key 比较。**该路径不调用 `is_unlocked`**；锁态只在 fastboot 写路径和 AVB 的 `read_is_device_unlocked` ops 中出现。
- **已证实**：顶层 vbmeta 的 public key 是 custom 0cf8…，**不是** ABL 硬编码的 OEM 4bdf…；所以 `ValidateVbmetaPublicKey` 必须走非 OEM/custom key 分支。该分支的 `UserKey`/`OutIsTrusted` 标志与 trusted table 的精确配合，本次没有完全反汇编到可下结论的变量级；**标未知**，不能声称一定通过。
- **强推测**：代码结构支持「锁态下 custom key 参与 AVB 公钥校验」；`read_is_device_unlocked` 提供锁态输入，用于 device state（green/yellow/orange/red）；custom key 的验证函数自身没有锁态门。**不能把代码路径存在等同于 feature 在设备上可用**：没有 devinfo 回读/日志。
- **未知（设备）**：实际 boot 时 key 是否落盘且被 getter 读到（flash OKAY 不是回读；无 post-flash devinfo dump）；`UserKey`/trusted table 是否把 custom key 判为 trusted；顶层 public key 校验是否先于 §2 的 descriptor 失败。 
- **修正**：`docs/49` 把 `0x1f754` 写成「自定义密钥 digest 路径」不准确；digest 是 `0x3f3d0`。`0x1f754` 是 devinfo 内公钥表查找（强推测），应单独归档。

---

## 6. Task 7：锁态下 Custom Key 是否进入实际 AVB 验证流程

| 问题 | 结论 | 证据 |
|---|---|---|
| 写 custom key 是否需要解锁 | **已证实：是** | flash handler 锁门 `0x6bc98` 调 `0x1e94c`；锁态打印 "Flashing is not allowed in Lock State"；写函数 0x1f46c 本身不再查锁 |
| 读 custom key / 计算 digest 是否排除锁态 | **已证实（代码）：否** | getter 0x1f6c4、digest 0x3f3d0、table fill 0x3fea4、ValidateVbmetaPublicKey 0x45b0c、ValidatePartitionPublicKey 0x45d98 均无 `bl 0x1e94c/0x1e974` |
| AVB 库怎么知道 locked/unlocked | **已证实** | `read_is_device_unlocked` ops 0x46274 → 0x1e94c，写 `*out`；这是 device state 的输入，不是 custom key 校验门 |
| 锁态下 custom key 是否「应该」走 yellow | **强推测** | AOSP AVB 的 custom key 正是 locked + yellow 场景；本机 `ValidateVbmetaPublicKey` 有非 OEM 分支；`read_is_device_unlocked` 单独提供锁态；没有发现锁态排除 custom key 的分支 |
| 设备端实际是否被接受 | **未知** | 无 logfs、UEFI 日志、post-flash devinfo；RED 本身不能区分「key 未接受」和「descriptor 失败」；§2 已有确定的 descriptor 失败点 |
| `lock_vivo` 是否清 custom key | **强推测：否** | lock_vivo/clear-auth 范围内无对 0xb140c/0xb1410 的引用；只有 flash handler 写、getter 读；无 post-lock devinfo 回读 |

**结论**：代码层面，锁态并不排斥 custom key；恰恰相反，custom key 路径是为 locked 状态准备的。**但本次设备上没有证据证明它真的被接受**；而且新顶层还有一个确定的 `init_boot` hash nbf 缺陷。**因此，这次 RED 不能证明「锁态下 custom key 不进入 AVB 流程」；它更可能是在顶层公钥被接受后，或更早，撞上了一个构建错误。** 需要 logfs/devinfo 回读才能把两者分开；目前两者都保留为候选。

---

## 7. Task 8：Chain/Hash Descriptor 与下级 vbmeta 的 OEM 扩展

- **AOSP 标准部分（已证实）**：`avb_slot_verify` 0x47b18 的 descriptor 循环对 tag 1/2/3/4 分派；hash 2 和 chain 4 都实现；hash 分支不加载下级 vbmeta，chain 分支加载并校验下级 vbmeta。源路径字符串 `edk2/QcomModulePkg/Library/avb/libavb/avb_slot_verify.c` 在 0x7de2a，说明处理器来自 AOSP libavb 的 OEM/Qcom 移植。
- **OEM 扩展部分（已证实）**：
  1. ABL 硬编码 OEM 顶层公钥 4bdf… 于 0x8ddb0；`ValidateVbmetaPublicKey` 先拿输入公钥与它比较，相等走 "Use OEM thing default!"；这是 OEM 扩展，AOSP 标准不会硬编码一个顶层 key。
  2. `avb_custom_key` 存储在 devinfo（0xb140c/0xb1410），不是独立分区；getter 0x1f6c4；写入需解锁；`ValidateVbmetaPublicKey`/`ValidatePartitionPublicKey` 会调用 getter；另外有 0x3f3d0→0x3fea4→0x9ac80 的 trusted table 写入路径。
  3. `read_is_device_unlocked` ops 0x46274 把 os 解锁态接进 AVB；device state 相关字符串（YELLOW 0x8979b 的 xref 0x3c354；RED 0x7e695 的 xrefs 0x3c23c/0x3c3d4）在 boot 流程 0x3c…。
  4. 另有 0x1f754 在 0xb1370 区域查公钥表（8×0x5e，调用者 0x4683c）；用途未完全解析，强推测是 OEM 公钥白名单查询，不是 custom key digest。
- **未发现的部分（未知）**：
  - descriptor 循环中没有针对 `boot`/`init_boot` 的 OEM 特判，也没有把「必须有 chain descriptor」作为条件；顶层 hash 的 tag 2 会被正常识别。
  - 没有在 `avb_slot_verify` 之外定位到「单独解析/校验 boot 或 init_boot 的内嵌 vbmeta」的代码。**这不等于它不存在**；OEM 的 GKI/boot 流程可能还有未覆盖的路径。若存在，init_boot 内嵌 vbmeta 用 custom key（0cf8…）而顶层已没有 init_boot 的 chain descriptor，可能与之不符，这是 §2.3 的第二风险。
- **结论**：**这次 RED 至少有一个已证的通用 AVB 失败点（nbf 未对齐）。** OEM 对 hash/chain 的类型处理本身没有发现额外障碍；OEM 的关键扩展在公钥信任（硬编码 OEM key + devinfo custom key）和锁态/设备状态，不在 descriptor 类型。AOSP 的 chain→hash 替换合法，但本机的实现脚本把 hash descriptor 的 nbf 写错了。

---

## 8. Task 9：Rollback Index、GPT、A/B Slot、init_boot 的不一致

### 8.1 Rollback

- **已证实**：顶层 stock/实验 `rollback_index` 均 0，`rollback_index_location` 均 0；顶层 rollback 值未变，没有顶层 rollback 不一致。
- **已证实**：stock chain descriptor 的 rollback locations：boot 1、dtbo 4、init_boot 0x12、pvmfw 0x13、recovery 2、vbmeta_system 0xa、vendor_boot 0xb。实验保留的 5 条 chain 的值与 stock 相同；boot/init_boot 改为 hash 后，**这两个 location 不再在顶层出现**；hash descriptor 没有 rollback location。boot/init_boot 通过顶层 chain 执行的 rollback 校验因此被移除。
- **已证实**：下级内嵌 vbmeta 的 `rollback_index` 为 0、header 的 rollback_index_location 为 0（父级 chain 的 location 才是实际存储位置）；stock 的下级公钥与 chain 公钥一致。
- **未知**：设备端实际存储的 rollback index（misc/RPMB/其他后端）没有读取；“移除 boot/init_boot 的顶层 rollback 校验”是否会被 OEM boot 流程视为必须，未知。**它不是目前可证实的 RED 原因**；但属于安全回归。
- **弱推测**：rollback 不一致不是本次 RED 的原因；顶层值相同、其余 chain 未变、boot/init_boot 的下级 vbmeta 仍保留原 rollback_index。没有正向证据。

### 8.2 GPT / vbmeta 分区

- **已证实**：本路线未改 GPT；`vbmeta_b` 分区 64 KiB；stock 前 8192 B = OS6 `vbmeta.img`，剩余 57,344 B 全零；实验镜像 8192 B。fastboot 写 8192 B 后，分区头部是实验 vbmeta，剩余仍为零；没有尾部残留 AVB footer/旧数据。
- **已证实**：`vbmeta_a` 仍为 stock；`vbmeta_b` 的 chain 部分保留 stock；`boot_b` baseline 仍是 stock；`init_boot_b` 被写为 patched+re-signed；`vbmeta_system`/`vendor_boot`/`dtbo`/`pvmfw`/`recovery` 均 stock。
- **强推测**：没有 GPT/分区大小/布局导致的 RED；如果有，也应是分区表或 vbmeta 分区尾部错误，而当前证据不支持。

### 8.3 A/B Slot

- **已证实**：设备当前 slot b；`vbmeta_b` 被改；`boot_b` stock；`init_boot_b` patched；`vbmeta_a` stock；`slot-successful:b=yes`（因此没有自动回退到 slot a）；RED 发生在 slot b 首次尝试。
- **未知/弱推测**：custom key 是设备级/全局的；若回退到 slot a，slot a 的 stock OEM vbmeta 可以走 OEM 硬编码 key 路径，但该路径没有被本实验触发。A/B 不是本次 RED 的直接原因；失败后无 fastbootd/recovery 是顶层校验失败后没有回退/恢复通道的结果。
- **弱推测**：A/B slot 状态不是根因；它解释了为什么没有 fallback，而不是为什么失败。

### 8.4 init_boot 与 boot 的具体不一致

- **已证实**：stock `init_boot` chain descriptor：OEM key 4bdf…，rollback loc 0x12，下级内嵌 vbmeta OEM 4bdf…，orig 2,461,696；实验顶层改为 hash，img_size 3,055,616，digest 对 patched init_boot 匹配。**init_boot 内嵌 vbmeta 已重签为 custom key 0cf8…**，但顶层已不再 chain 到它；它位于 hash 覆盖的 image_size 之后（footer/vbmeta 区）。
- **已证实**：stock `boot` chain descriptor：OEM key 4bdf…，rollback loc 1；实验顶层改为 hash，img_size 37,842,944，digest 对 stock boot 匹配；**boot 未 patch/flash**，其内嵌 vbmeta 仍 OEM 4bdf…；但顶层也不再 chain 到它。**boot 的 chain→hash 改动没有必要**。
- **已证实（新缺陷）**：init_boot 的 hash descriptor 的 nbf 189 不是 8 的倍数；这是本次唯一未对齐的 descriptor（§2.2）。ABL 会在 descriptor 校验阶段拒绝它。**这是 init_boot 相关的最直接、确定的不一致。**
- **强推测**：除 nbf 外，若 OEM boot 流程会独立校验 init_boot 内嵌 vbmeta，则 custom key 重签（0cf8…）与 OEM 硬编码 key/原 chain key（4bdf…）不一致，会成为第二个失败点；**本次没有找到这样的独立校验代码**，所以只能标强推测/未知。boot 的内嵌 vbmeta 是 OEM，不会出现同样的 key 不匹配。
- **旧记录偏差**：`docs/50` 表格的 `boot_patched_resigned.img`、`boot` hash 38,436,864、`boot` 内嵌 vbmeta 重签，属于**早期构造版本**；最终产物 `vbmeta_new.img` 的 boot hash 是 37,842,944（stock boot），实验记录也表明实际 flash 未包含 boot；`docs/50` 未同步。当前 `vbmeta_new.img` 的 boot hash 与 stock boot 匹配；如果当初实际刷了 boot_patched，则 boot hash 会不匹配，但现有记录和设备 baseline 不支持这一点。**这属于记录不一致，不是当前已证实的设备失败原因；但它会误导后续核对。**

---

## 9. 根因排序与证据缺口

### 9.1 排序

1. **已证实的结构缺陷（最高置信）**：新顶层 `init_boot` hash descriptor nbf=189 未按 8 字节对齐；ABL 通用 descriptor 校验器 `0x4bb48` 在 `0x4bc6c` 的 `tst x0,#7` 拒绝；hash 校验器 `0x4c99c` 调用它；descriptor 循环 `0x48648` 调用 hash 校验器。**若顶层公钥校验先通过，这就是 RED 的直接失败点。** 该缺陷由 `scripts/build_custom_key_route_os6.py:186-190` 的 `nbf2 = body_len` 造成。 
2. **未知/强推测**：顶层 custom key 在锁态未被接受（`ValidateVbmetaPublicKey` 的 custom/user key 分支、`UserKey` 标志、trusted table 0x9ac80、devinfo getter 0x1f6c4 的实际组合）。代码路径存在、写/读/锁态分析支持，但无设备回读；若它先失败，RED 也会出现。 
3. **未知（第二结构风险）**：若 OEM boot 流程独立校验 boot/init_boot 内嵌 vbmeta，init_boot 的 custom-key 重签与已移除的 OEM chain key/硬编码 OEM key 不一致；boot 内嵌仍 OEM。未找到该独立校验代码。 
4. **弱/无证据**：header flags=1（hash/chain 仍被处理）；chain descriptor flags=0（未变）；rollback/GPT/A/B（无已证不一致）；init_boot hash digest/image_size（匹配）。

### 9.2 需要的证据（只读）

- **`logfs` / UEFI 启动日志**：能区分 `ValidateVbmetaPublicKey`/`GetUserKey failed`（公钥路径）与 `num_bytes_following`/descriptor 校验失败（nbf）。这是唯一能直接归因的运行时证据；设备现在没有，售后刷机前若能保留/导出最好。
- **锁后 `devinfo`**：确认 custom key length/data 是否在 0xb140c/0xb1410 区域（分区偏移以该结构为准）、valid flag 0xb1370 是否有效。可证明 key 是否真的落盘；不能证明 UserKey 判定。
- **锁后 `boot_b` 的 sha**：设备 baseline 是 stock boot；若最终实际刷了 boot_patched，则 boot hash 也会不匹配；当前最终 vbmeta 取 stock boot，记录称未刷 boot。**如果售后前能只读 dump `boot_b`，可以排除/确认这层**；否则以现有记录为准，并标注记录冲突。
- **`vbmeta_b` 的 post-flash dump**：确认设备上确实是我们解析的 8192 B（不是部分写入/旧版本）；日志/dump 比当前离线文件更强。

### 9.3 对修改方案的态度

本次不生成未经验证的刷写方案。可以确认的只是：**新 `init_boot` hash descriptor 的 nbf 必须与 OEM 一样按 8 字节对齐（init_boot：189→192，补 3 个零字节；boot 184 已经对齐），然后重新签顶层 vbmeta，并用真正会做 descriptor 校验的 `avb_slot_verify`（或 ABL 的 0x4bb48/0x4c99c 路径）重新验收。** 该修正本身是构建缺陷修复，不是「已验证的分区修改方案」；在重新上机前仍需独立验证，且 custom key 机制仍未被真机确认。**不要把本次 RED 继续当作「custom key 机制失败」的证据。**

---

## 10. 对照表：旧文档需要纠正的点

| 文档/说法 | 现状 | 处理 |
|---|---|---|
| docs/50「顶层改用 hash 后，保留重签 embedded vbmeta 无副作用」 | **未证**；且新 init_boot hash nbf 未对齐 | 删除「无副作用」的确定性；改为待验证，并记录 nbf 缺陷 |
| docs/50 `boot_patched_resigned.img`、boot hash 38,436,864 | 最终产物为 stock boot 37,842,944；实际 flash 未含 boot（实验记录） | docs/50 记录的是早期构造；以 `vbmeta_new.img` 与实验记录为准，补充差异 |
| docs/49「0x1f754 是自定义密钥 digest 路径」 | 0x1f754 是 devinfo 公钥表查找（强推测）；digest 是 0x3f3d0 | 纠正文档 |
| docs/50「设备端 libavb 自洽校验全过」 | 只调 `avb_vbmeta_image_verify`（header/签名/公钥），未走 descriptor 遍历/ABL 公钥验证 | 补注覆盖范围；本次 nbf 缺陷未被它捕获 |
| docs/48（OS4）的地址/结论 | OS4 地址（0x7d100/0x11390 等）不能直接当 OS6；OS6 用本报告地址 | 交叉引用时标清楚版本 |
| 先前「RED 根因未知」 | **已找到一个确定的结构缺陷**；custom key 路径仍未证实 | 根因分层改为：已证 nbf 缺陷 + 未知公钥路径 |

---

## 11. 附：本次核对的关键地址与字符串（OS6 ABL）

| 对象 | 地址/说明 |
|---|---|
| `avb_slot_verify` 入口（含 descriptor 循环） | 0x47b18；tag 分派 0x48558；hash 分支 0x48634/0x48648；chain 分支 0x487c8；kernel cmdline 分支 0x486e8；hashtree 分支 0x48580 |
| hash descriptor 校验器 | 0x4c99c（0x4c9e0 调通用校验器） |
| 通用 descriptor 校验器 | 0x4bb48；nbf 对齐检查 0x4bc6c (`tst x0,#7`) |
| chain descriptor 校验器 | 0x4cfe0（0x4d228 的 "Invalid tag for chain partition descriptor" 路径） |
| kernel cmdline descriptor 校验器 | 0x4cd88（由 0x486f0 调用） |
| ValidateVbmetaPublicKey | 0x45b0c；调 getter 0x46d34（0x45b8c）；比较 OEM 公钥 0x8ddb0；OEM 默认字符串 0x851c1；GetUserKey 失败串 0x88219（0x45bd0） |
| ValidatePartitionPublicKey | 0x45d98；调 getter 0x46d34（0x45e20） |
| read_is_device_unlocked AVB ops | 0x46274；0x4628c 调 0x1e94c |
| GetUserKey getter | 0x1f6c4；调 0x1fce4（0xb1370 valid）；返回 0xb1410 / [0xb140c]；失败日志 0x1f734（0x7e33e） |
| avb_custom_key 写入函数 | 0x1f46c；写 devinfo 0xb140c/0xb1410；持久化 0xbc6c |
| custom key digest | 0x3f3d0；在 0x3fea4 的 0x40014 调用 |
| trusted public key table fill | 0x3fea4；表 0x9ac80+idx*0x578，digest+0x460；调用者 0x402c8/0x41ed0 |
| devinfo 公钥表查找 | 0x1f754；表 0xb1370+0x9a0；调用者 0x4683c |
| 硬编码 OEM 顶层公钥 | 0x8ddb0，520 B，SHA256 4bdf…（与 stock 顶层 key 相同） |
| YELLOW/RED 字符串 | YELLOW `Your device has loaded a different operating system` 0x8979b（xref 0x3c354）；RED `Your device is corrupt...` 0x7e695（xrefs 0x3c23c/0x3c3d4） |
| 旧 boot/init_boot 公钥/哈希 | stock top chain keys 全部 4bdf…；stock boot/init_boot 内嵌 key 4bdf…；patched init_boot 内嵌 key 0cf8…；新顶层 boot hash img_size 37,842,944；init_boot hash img_size 3,055,616；新顶层 init_boot hash nbf 189（缺陷） |
