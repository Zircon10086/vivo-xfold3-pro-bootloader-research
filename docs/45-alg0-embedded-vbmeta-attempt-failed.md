# 45 · alg=0 内嵌 vbmeta 持久 root 路线：真机尝试与失败结论（2026-12-15 20:2x）

> 用户已修好手机（当前 slot `_b`，Android 正常启动）。本文件记录修复后的准备、alg=0 两次真机尝试结果、验证工具与未决点；**当前设备已恢复为绿色锁定状态**（oem_b 官方、vbmeta_oem_a 原始、GpuConfiguration 基线，cmdline 无注入）。

## 1. 修复后的设备状态与准备

- 修复后：`PD2337_A_14.0.18.7.W10.V000L1`、slot **b**、`verifiedbootstate=orange`（当时我们此前注入残留？修复后初查为 green 前状态）、`ro.debuggable=0`、`ro.secure=1`。
- 经 99491 stage 读取核对：
  - `oem_b`（super 中读取的是 oem_a 偏移的先期读法；后确认活动槽为 b）**oem_a 内容 = 官方（sha e4421721…）**；
  - `vbmeta_oem_a` 仍为我们上轮的修改版（sha 15833b74…）→ 已通过 stage 回写 **原始 64KB**（sha a772563e…），回读一致；
  - `uefivarstore`：GpuConfiguration recsize=94（上轮坏记录，值基线 26B）、HwFenceConfiguration 59B orange 值仍在；将 **GpuConfiguration 两 bank recsize 改回 84**（值不变），写回并回读；`oem set-gpu-preemption` 恢复可用。
- **Fastbootd 自恢复保险已验证**：
  - 通过 ABL fastboot 执行 `oem set-gpu-preemption 1 androidboot.verifiedbootstate=orange`（值 63B，ABL 自算 recsize）→ 重启后 `ro.boot.verifiedbootstate=orange`、`ro.boot.flash.locked=0`；
  - `adb reboot fastboot` / ABL fastboot→`fastboot reboot fastboot` 时 `is-userspace: yes`、**`unlocked: yes`**；
  - 该状态下 `fastboot flash oem_b out/recovery/oem_official_OS4.img` 成功（端口验证），随后正常启动。故后续 oem 写入失败可经 ABL fastboot → fastbootd 回刷官方（两次失败均以此恢复）。

## 2. alg=0 两次真机尝试（均失败）

1. **主镜像** `out/persistent_root_plan/oem_rooted_alg0vbmeta_OS4.img`（oem.prop 注入 `ro.debuggable=1`/`ro.secure=0` + 新树 root `807d…` + 0x229000 处 alg=0 vbmeta）：fastbootd 写入 `oem_b` OKAY → 重启后**回 ABL fastboot**（`is-userspace: no`、`unlocked: no`）→ 用 fastbootd 回刷官方 oem_b → 正常启动。
2. **测试 A**（隔离 alg=0 本身）：官方数据/树 + 仅把 0x229000 处内嵌 vbmeta 换成 alg=0（保留旧 root `02f7…`，auth=0、aux=256、descriptors 在 aux 起始）：同样**回 ABL fastboot** → 回刷官方恢复。
   → 说明失败与 oem.prop/新数据/新树无关，出在 **alg=0 内嵌 vbmeta 这条路径的某个环节**。

镜像一致性离线复核（主镜像）：footer `AVBf` 原始（orig=0x21d000, voff=0x229000, vsize=0x540）；vbmeta alg=0/auth=0/aux=256/descriptors=(0,248)；descriptor tag=1 len=232 name=`oem` tree_off=0x21d000 tree_size=0x6000 fec_off=0x223000 fec_size=0x6000 roots=2；root=`807d…`；按 top-down 布局重算的哈希树与镜像内存储树**逐块一致**、root=H(salt||top block) 一致；FEC 区未改（旧数据 parity，数据无错时不使用）；footer 与官方一致。Test A 同样校验通过。

## 3. 设备端 libfec 复现（parse_test）

- 源码 `scripts/parse_test.c`，NDK 27.3 编译为 `out/parse_test`（aarch64），推到设备 `/data/local/tmp` 用 shell 运行（permissive），`dlopen("/system/lib64/libfec.so")` 解析并调用
  `parse_vbmeta_from_footer(fec_handle*, std::vector<uint8_t>*)` 与 `parse_avb_image(fec_handle*, const vector&)`。
- 对 `oem_official.img`、`oem_testA.img`、`oem_main.img` 三个文件：
  - `parse_vbmeta_from_footer` 均返回 **0**，输出 vbmeta 向量 1344 B；
  - `parse_avb_image` 均返回 **0**。
  → 单从这两个解析函数看，**alg=0 vbmeta（含 Test A 与主镜像）被接受**；真机启动失败发生在 **解析之后** 或 **真实 handle/调用路径与测试 harness 的差异**（harness 自己构造 handle，未走完整 fec_open 参数/字段）。
- 另外尝试在 harness 调用 `fec_verity_get_metadata(handle,&metadata)`：对三个文件都返回 -1（包括官方）——因为 harness 的 handle 缺少 fec_open 完整上下文（如 handle+0xa0 等字段），说明该 harness 不能代表 fs_mgr 的完整流程；**尚未确定真实失败点是 fec_verity_get_metadata 的 metadata[0] 判断、dm-verity 表构造，还是 libdm 创建失败**。

## 4. 当前结论与下一步

- **alg=0 内嵌 vbmeta 路线目前“未验证成功”**：真机两次尝试都导致无法启动；不能按现有构造直接上机再试。
- 下一步可做（需继续调试）：
  1. 拿到失败启动的 **first-stage init / libfs_mgr 日志**（当前 pstore 空；可尝试用 logdata 更大范围、或临时在 oem.prop 禁用 logd 无关；或给 init 注入 console/ramoops 不可行）；更实际的是在设备上写一个 **调用完整 fec_open() + fec_verity_get_metadata()** 的 harness（需要弄清 fec_open 参数及 handle 字段，本次已开始，`fec_open` 导出地址 0x879c，`fec_verity_get_metadata` 0x82b8；harness 调 fec_open 返回 0 但 handle+0xa0=0，需对齐 fs_mgr 调用约定/字段）。
  2. 对比官方 alg=1 与 alg=0 在 fec_open 后 handle 的差异（若 alg=0 缺某个字段，如 +0xa0 / metadata[0] 不为 0，则 fs_mgr 会 return -2/-1）。
  3. 若 alg=0 在真实 fs_mgr 路径被 metadata 检查挡住，可尝试 **自签名 alg=1 vbmeta**（把公钥放在 vbmeta 内、用自生成 RSA2048 密钥签名；libavb 会验证自洽签名但不比对可信锚点，返回 0=OK；若 alg=0 因“未签名”被某个 vivo 分支拒绝，自签名可能通过）。需用 avbtool（或手写 RSA PKCS#1 v1.5 SHA256 + 公钥 blob）生成，并保证 header 检查（auth/aux 64 对齐、hash/signature 位于 auth、pk 在 aux）。
- **即便 alg=0/自签名通过，该路线得到的是 `ro.debuggable=1`/`ro.secure=0` 的持久 root（每次启动 `adb root`）；KernelSU LKM 仍需每启动后加载（`ksud late-load`），能否自动加载（init 不 import /oem、/vendor/vgc 的 rc；无 setuid→init 通道）仍是另一个问题**。OEM 修改会牺牲 2 个属性（cmiit_id、netaccess.version）以维持 952B 文件布局；后续若重建 EROFS 可避免。

## 5. 当前设备状态（已恢复干净）

- `oem_b` = 官方（sha e4421721…）；`vbmeta_oem_a` = 原始（sha a772563e…）；`uefivarstore` GpuConfiguration recsize=84 基线值 `" msm_kgsl.preempt_enable=1"`、HwFence 仍有 59B orange 旧值（无害）；HAV 注入已通过 `oem set-gpu-preemption 1` 还原；
- 重启后：slot `_b`、`verifiedbootstate=green`、`flash.locked=1`、`ro.debuggable=0`、`ro.secure=1`、`veritymode=enforcing`、SELinux Enforcing、cmdline 仅 `msm_kgsl.preempt_enable=1`。
- 设备 `/data/local/tmp` 测试镜像与 parse_test 已删除；`exp99491*` 等现有工具保留。

## 6. 20:35 截止时的希望评估与建议

- 评估：alg=0 当前形态成功希望 **30–40%**；加自签名 alg=1 变体，拿到“每次启动 adb root”的持久 root 希望 **40–50%**；若要求重启后自动有 KernelSU 模块，整体 **≤30%**。
- 支持希望的事实：libavb 无锚定、alg=0 返回 1；设备端 harness 里真实 `fec_open()` 对官方/TestA/主镜像均返回 0；TestA 已排除数据/树/footer/oem.prop。
- 拉低希望的事实：两次真机启动失败，first-stage 日志无留存，失败点未定位；存在“ABL 或 vivo 的 fec_verity_get_metadata 对 alg=0/无签名额外拒绝”的可能（若如此 alg=0 是死路，只能再试自签名 alg=1）；每次真机试验都要刷 oem + 失败回刷；且即使成功也只是持久 adb root，KernelSU 自动加载仍未解决。
- 建议：**不把 alg=0 当主线**；若还要花时间，设 2–3 个“不刷机”的止损实验（完整 fec_open→fec_verity_get_metadata harness 对比 official/alg0；若指向无签名被拒 → 自签名 alg=1 一次），没有明确进展就放弃并转临时 root → KernelSU LKM late-load。

## 7. 追加（20:23–20:35 快速验证）：alg=0 本身被拒

- **TestB**（官方 oem，仅把 0x229000 处内嵌 vbmeta 的 `algorithm_type` 1→0，保留原 auth=0x140/aux=0x300/descriptors@0x240 布局与签名/公钥块；sha256 b91319c9…）：fastbootd 刷入 → 重启后**仍回 ABL fastboot** → fastbootd 回刷官方恢复。至此三种 alg=0 形态（主镜像 / TestA 改布局 / TestB 原布局）全部启动失败。
- **设备端 handle 对比**（`out/parse_test`）：真实 `fec_open()` 对官方、TestA、主镜像都返回 0；handle+0x08/+0x10/+0x20/+0x68/+0x78 完全相同（官方与 alg0 一样：+0x68=0x21d000，+0x78=0x23d000，+0x10=0x223，+0x20=0x223000），+0x80..+0xc0 全 0；`fec_verity_get_metadata` 对三者都返回 -1（含官方，因 harness 环境与真实 fs_mgr 不完全一致，暂不能作准）。
- **推断**：userspace 的 libfec 解析层接受 alg=0（fec_open=0、handle 一致），唯一 4 字节改动就导致启动失败，说明拒绝发生在 **userspace 之前（ABL/bootloader 或 UEFI VerifiedBoot）**，或某处验证器要求签名 vbmeta（返回 0），alg=0（返回 1）不被接受。
- **结论**：**alg=0 无签名路线按现有证据基本判死**（三种构造全失败）。若还想在 alg 路线上花时间，唯一变体是**自签名 alg=1**（签名自洽→libavb 返回 0）；但若 bootloader 用内置可信公钥锚定，则同样失败。建议最多做一次自签名 alg=1 的实验，不成功即转临时 root → KernelSU LKM late-load。
- ABL 日志（logfs）中未见对 oem 分区的 AVB 错误；vbmeta.img 的 chain 仅含 boot/init_boot/vendor_boot/recovery/dtbo/pvmfw/vbmeta_system（无 vbmeta_oem/vgc）；ABL 日志只出现 `Partition vbmeta_oem_b has slot`，未直接证明它校验了 oem 内嵌 vbmeta。拒绝发生在哪一层仍**未定位**（无 first-stage 日志）。
- 追加闭环：设备端 harness 对 TestB 同样 `fec_open=0`，handle 与官方完全一致（+0x68=0x21d000、+0x78=0x23d000、+0x10=0x223、+0x20=0x223000，+0x80..+0xc0 全 0）。即 userspace libfec/fs_mgr 一侧对官方与 alg0 的输入完全一致（TestB 数据/树/root 也全是官方），官方能启动而 TestB 不能，**拒绝只能发生在 userspace 之前（bootloader/UEFI）**，或某验证器要求签名 vbmeta=OK(0) 而不接受 alg=0 的 1。
- 对最终目标的影响：alg=0（无签名）路线**判死**；剩余唯一变体为**自签名 alg=1**（若 bootloader 仅要求验证通过=0 而不锚定内置公钥则可能过；若锚定 OEM 公钥则同样失败，估计 20–30%）。即便通过，KernelSU 自动加载仍未解决。

## 8. 20:31–20:38 最后尝试：自签名 alg=1 也被拒

- **构建**（`scripts/build_selfsigned_vbmeta.py`）：自生成 RSA2048 密钥（`out/persistent_root_plan/selfsigned_rsa2048.pem`），按官方内嵌 vbmeta 同布局（auth=0x140、aux=0x300、hash@0/32B、sig@32/256B、pk@248/520B、desc@0/248B、release `avbtool 1.2.0`）构造 SHA256_RSA2048 自签名 vbmeta；公钥 blob = `n0inv` + n + rr（Montgomery），签名=PKCS1v1.5+SHA256(DigestInfo)。产物：
  - `vbmeta_selfsigned_root807d.bin`（新树 root 807d，sha256 ef54e340…）
  - `oem_rooted_selfsigned_OS4.img`（新数据+新树+自签名 vbmeta，sha256 affa4ad1…）
  - `vbmeta_selfsigned_oldroot_TestC.bin` / `testC_oem_official_selfsigned.img`（官方数据+原旧 root 描述符+自签名 vbmeta，sha256 d916c29d…）
- **设备端 libfec 验证**（`scripts/verify_vbmeta.c` → `out/verify_vbmeta`）：自签名 vbmeta 调用真实 `avb_vbmeta_image_verify(buf,1344,NULL,NULL)` 返回 **0（OK）**；真实 `fec_open()` 对自签名主镜像返回 **0**，handle 与官方完全一致。
- **真机结果**：自签名主镜像（新数据）刷入 oem_b → **仍回 ABL fastboot**；隔离的 **TestC**（官方数据/root + 自签名 vbmeta，仅 vbmeta 不同）同样**回 ABL fastboot** → fastbootd 回刷官方恢复。
- **结论**：userspace 的 libfec 对自签名 alg=1 完全验证通过（verify=0、fec_open=0）而设备仍不能启动，证明**拒绝发生在 bootloader/UEFI（userspace 之前）**，并且**自签名（非 OEM 密钥）同样不被接受**——即 bootloader 对 oem 内嵌 vbmeta 做了锚定 OEM 公钥的校验（或等价强校验）。**alg=0 与自签名 alg=1 均已判死，alg 家族路线到此结束。**
- 设备已恢复：`oem_b` 官方、green、locked、Enforcing；测试文件已清理。
