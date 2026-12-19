# 42 · vverify 真实验证路径：vivo libfec 解析分区内嵌 AVB vbmeta（无公钥锚定）

> 2026-12-15 晚，离线（设备仍停 ABL fastboot）。从 `rom/os4/images/system.img`（EROFS，压缩）用 erofs-tools 取到 `/system/lib64/libfs_mgr.so`（655,056 B）与 `/system/lib64/libfec.so`（90,808 B）后完成。

## 1. 结论（先说）

1. `oem`/`vgc` 的 `vverify` 走的是 **legacy `verify` 分支**：`fs_mgr_mount_all` → `fs_mgr_setup_verity` → **vivo 改过的 libfec `fec_open`** → **`parse_vbmeta_from_footer` + `parse_avb_image`**。它读的是**分区末尾 AVB footer 指向的、分区内嵌的 vbmeta**，不是独立分区 `vbmeta_oem_a`。
2. 本次启动失败的直接原因（静态确证）：嵌入式 vbmeta 仍是旧的、alg=1 签名的（hashtree root `02f7…`），而我们重算的新树 root 是 `807d…` → dm-verity 根不匹配 → `/oem` 挂载失败 → 启动失败。
3. **校验器没有公钥锚定**：`parse_vbmeta_from_footer` 调 `avb_vbmeta_image_verify(vbmeta, vbmeta_size, NULL, NULL)` 后只检查**返回码 < 2** 即接受；而 libavb 对 `algorithm_type == NONE(0)` 返回 **1**（0x10B08），自签名（公钥在 vbmeta 内自洽）返回 **0**。因此把嵌入式 vbmeta 换成 **alg=0 无签名版**（或自签名版）且 root 指向新树，就能让修改后的 oem 数据通过校验。→ 持久 root 路线**可行**（需写权限；当前设备不可写）。
4. 独立 `vbmeta_oem_a`（alg=0，含 ~30 条 property 描述符 + hashtree 描述符）**不参与** `fs_mgr_setup_verity` 的这条校验；我们改它的 root 对启动失败无影响（但 init 是否另外读它的 property 描述符仍未追清，见 §5）。
5. 设备恢复仍被“没有可写通道”卡住：本次分析无法改变设备不可启动的现状；但给了明确的恢复后持久 root 方案与自恢复保险步骤。

## 2. fstab 与分发（事实）

`vendor.img:/etc/fstab.qcom`（OS4）：

```
oem   /oem        erofs ro wait,slotselect,vverify,logical,first_stage_mount
vgc   /vendor/vgc erofs ro wait,slotselect,vverify,logical,first_stage_mount
system ... avb=vbmeta_system ...
```

- `vverify` 与 `verify` 在 init 里同置 flags bit6（0x40）。
- `fs_mgr_mount_all`（libfs_mgr 0x369d8）：
  - flags bit16（0x10000 = `avb`）→ `AvbHandle::SetUpAvbHashtree`（0x372d0）；
  - `avb_keys` 非空 → `AvbHandle::SetUpStandaloneAvbHashtree`（0x36fd0）；
  - 否则（我们的 oem/vgc）→ 0x373d4：`tbz w8,#0x6 → skip`，即 verify 位为 1 时调 **`fs_mgr_setup_verity(entry, true)`**（0x373e0）。
- `fs_mgr_setup_verity`（libfs_mgr 0x485c0）开头：`fec_open(&handle, blk_device, …)`（0x993f0 PLT）→ 失败返回 -1；成功后 `fec_verity_get_metadata(handle, &metadata)`；`metadata[0]` 非 0 → 返回 -2；后续按 `fs_mgr_load_verity_state` 的 mode 建 dm-verity。
- 相关错误字符串（libfec.so）：`failed to verify avb vbmeta, status: %d`、`failed to find avb hashtree descriptor`、`Signature is not entirely in its block.`、`Padding length does not match hash and signature lengths.`。

## 3. libfec 的 AVB 路径（事实，函数/偏移均为 libfec.so 内）

- `fec_open`（0x879c）内两处调用：
  - 0x8a1c `bl parse_vbmeta_from_footer@plt`（0xe0f8）；
  - 0x8b50 `bl parse_avb_image@plt`（0xe3a0）。
- `parse_vbmeta_from_footer(fec_handle*, vector<uint8_t>*)`：
  - 检查分区大小 ≥ 0x41；`raw_pread(filesize-0x40, 64)` 读 footer；`avb_footer_validate_and_byteswap` 校验 footer；
  - 大端读 footer：`vbmeta_offset = [footer+0x14]`、`vbmeta_size = [footer+0x1c]`（0xE1B4/0xE1A4 处 load）；
  - 校验 `vbmeta_offset + vbmeta_size + 0x40 <= 分区尺寸`；从 `vbmeta_offset` 读 `vbmeta_size` 字节到 vector；
  - 调 `avb_vbmeta_image_verify(buf, size, NULL, NULL)`（0xE288）；`cmp w0,#2; b.hs 0xE308`（失败日志 `failed to verify avb vbmeta, status`）→ **只接受 0 或 1**；
  - 成功则把 vbmeta 字节 vector 返回给上层的 `parse_avb_image`。
- `parse_avb_image(fec_handle*, vector<uint8_t> const&)`：
  - `avb_descriptor_foreach` 遍历 vbmeta 描述符（0xE3F0 传整个 vbmeta 向量）；
  - 找 tag=1 的 hashtree 描述符并 `avb_hashtree_descriptor_validate_and_byteswap`；
  - 读 `image_size`、`tree_offset`、`tree_size`、`fec_offset`、`fec_size`、`salt_len/salt`、`root_len/root` 等（0xE42C–0xE598），填入 `fec_handle`（偏移 +0x20 等）；名字校验对 `oem` 成立（描述符 name 就是 `oem`）。
- 内嵌 libavb 的 `avb_vbmeta_image_verify`（0x105f8）：
  - 校验 magic/版本/release_string（0x106AC–0x107FC），authorization 头部对齐：`auth % 64 == 0`（0x10804 `tst x1,#0x3f`）、`aux % 64 == 0`（0x10810 `tst w8,#0x3f`），`0x100+auth+aux <= length`（0x10870–0x1087C），内部 offset/size 边界检查；
  - 0x10A88：`ldr w0,[header+0x1c]`（algorithm_type），`cbz w0,0x10B08` → **`mov w0,#1`；ret**（NONE 返回 1）；
  - 其他算法走 hash/signature 验证（使用 vbmeta 内嵌 public key；out_public_key 为 NULL）；自签名一致即返回 0。
- **没有任何对 public key 的可信锚定/哈希比较**（调用参数 x2=x3=0，函数返回后只用返回码）。

## 4. 对本次设备状态的含义

- 官方 oem 镜像：2,347,008 B；footer `AVBf`（version 1，BE）：`original_image_size=0x21d000`、`vbmeta_offset=0x229000`、`vbmeta_size=0x540`；`0x229000` 处旧的嵌入式 vbmeta 为 alg=1（RSA2048，auth=0x140、aux=0x300），hashtree root `02f7c4d0…`；`0x23c000` 最后一个块只有 footer。
- 我们的写入：`[0,0x229000)` 换成新数据 + 新树（root `807d8033…`）；`0x229000..0x23d000` 保持原样（旧 vbmeta + footer）。
- 因此 `fec_open` 解析到旧 root `02f7…`；dm-verity 用旧 root 校验新树 → 根不匹配 → `oem` 挂载失败 → 设备回 fastboot（与观察一致）。
- 独立 `vbmeta_oem_a`（设备上原 64 KiB，前 4 KiB 为 alg=0 的 4 KiB vbmeta）**不在这条路径上**；我们改它的 root 是无效动作。

## 5. 衍生线索：独立 vbmeta_oem 的 property 描述符

官方 `vbmeta_oem`（4 KiB，alg=0）从 0x100 起有 2896 字节描述符：约 30 条 tag=0 property 描述符 + 末尾 tag=1 hashtree（name=oem，root 02f7…）。property 描述符结构里 **key 固定为 `ro.oem.avbtool.test`**，**value 为 `key=value` 文本**（如 `com.android.build.boot.security_patch=2024-09-01`、`ro.build.netaccess.version=PD2337B_A_14.0.18.7.W1…`、`persist.vivo.netlock=CTCC_CMCC_…`、`ro.vivo.oem.name=…`），共 ~30 条，内容与 `/oem/oem.prop` 对应。

- `libfs_mgr.so` 有 `GetAvbPropertyDescriptor(std::string const&, vector<VBMetaData> const&)`（0x8e6a0），并且 libfs_mgr 内有字符串 `/oem`（0x202d3）与 `/vendor/vgc`（0x1ff2b）；init 内有 `load_vgc_extra_props` 字符串（0x1dca2）及 `The prop is not from vgc prop file or cannot override prop`（0x1d31c）等。
- **待确认**：init 是否在早期读取 **独立 `vbmeta_vgc`/`vbmeta_oem` 分区** 的 property 描述符并 `SetProperty`；若是，则它们（alg=0、无签名）是另一个属性注入面，且可能比改 oem 更简单。本次未完成 xref/调用链确认（`GetAvbPropertyDescriptor` 在 init 的导入符号中没有出现；init 可能自实现或由 vendor init 使用）。

## 6. 已完成产物（未上机验证）

- `out/persistent_root_plan/oem_rooted_alg0vbmeta_OS4.img`（2,347,008 B，sha256 `20d914921213291a7d03363a82975d6bc8b9533bcfe2b82ee9ba172667b71fe1`）：
  - `[0,0x229000)` = `out/oem_new.img`（`ro.debuggable=1`、`ro.secure=0` + 新哈希树）；
  - `0x229000` 起 0x540 = 新 alg=0 嵌入式 vbmeta（auth=0、aux=256（≤64 对齐）、descriptors 248、alg=0、hashtree root=`807d…`、salt 原样、release_string 原样）；
  - footer 保持 `vbmeta_offset=0x229000, vbmeta_size=0x540`。
- `out/persistent_root_plan/vbmeta_embedded_alg0_OS4.bin`（1,344 B）。
- 构建脚本：`scripts/build_oem_root_image.py`。
- 方案与上机/回滚步骤：`out/persistent_root_plan/README.md`。

## 7. 不确定性 / 风险

- 以上“alg=0 被接受”基于 libfec/libavb 反汇编路径与返回码比较（静态）；**未在真机验证**。若我们构造的 vbmeta 在某个未覆盖的边界检查上失败（例如 libavb 对 hash/signature offsets 的额外一致性要求），设备会再次无法启动。
- 因此上机前先做 `out/persistent_root_plan/README.md` 的“自恢复保险”：修好 `uefivarstore` 的 `GpuConfiguration`，用 `oem set-gpu-preemption 1 androidboot.verifiedbootstate=orange` 让 fastbootd 能解锁刷分区（`GetDeviceLockStatus` 只读 `/proc/cmdline`），之后任何失败都可通过 fastbootd 刷回官方 oem。
- 持久 root 不等于 Bootloader 解锁（`unlock_auth`/`secure` RSA 仍不可伪造）；本方案只是后续解锁研究的平台。

## 8. 工具备注

- 从 `system.img`（EROFS，压缩）提取文件用了 sekaiacg/erofs-tools 的 Cygwin 版本（`dump.erofs.exe --path=/system/lib64/libfec.so --cat system.img > libfec.so`），经 gh-proxy 下载；临时目录 `%TEMP%\xf3` 会话结束前清理。
- `libfs_mgr.so` 符号（`llvm-nm -D -C`）：`fs_mgr_setup_verity` 0x485c0；`AvbHandle::SetUpAvbHashtree` 0x87a6c；`SetUpStandaloneAvbHashtree` 0x879b4；`AvbHandle::Open` 0x873ec。
