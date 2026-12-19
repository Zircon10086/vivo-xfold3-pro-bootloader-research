# 24 · OS4/OS5 启动链差异与解锁状态来源审计

> 2026-12-13 · 本机离线分析；无手机连接、无分区写入。
> 范围：`out/images/os4` 与 `out/images/os5` 的 21 对镜像；嵌入式 ABL ARM64 PE；`IsAllowUnlock`、当前锁态与 unlock-auth 拒绝分支。

## 0. 结论摘要

1. **两套启动镜像不是同一份镜像的简单复制**：21 对同名镜像 SHA-256 全部不同；其中 5 个文件的长度也变化。OS4 与 OS5 的 ABL 内层 PE 大小、`.text` 长度和关键地址均不同，需按版本分别分析，不能把 OS4 地址直接套到 OS5。
2. **两版 ABL 都包含解锁鉴权、`hedgehog`、`IsAllowUnlock` 和“unlock 状态 + auth 失败时拒绝启动”的控制流。** OS5 不是“没有该鉴权”的早期版本。
3. **`IsAllowUnlock` 与“设备当前已解锁”是两项不同状态。** 两版的 `IsAllowUnlock` 都由一个名为 `frp` 的记录中末字节的 bit 0 赋值；最终启动拒绝分支则使用单独取得的状态值 `w19` 和 auth 失败值 `w21`。目前没有证据表明只改变 `IsAllowUnlock` 就能改变已解锁状态或替代 signed unlock auth。
4. 本报告完成了**镜像级全量哈希审计**和**ABL 的定点静态对照**。UEFI、XBL、TZ、`uefisecapp` 等其余组件已确认版本不同，但尚未完成逐函数语义差分；不把哈希差异误写成行为差异。

## 1. 方法与校验

- 镜像来源：`out/images/os4/*.img`、`out/images/os5/*.img`。
- 21 对镜像逐一计算 SHA-256，并比较长度；全部同名配对均存在，哈希全部不同。
- 使用现有 `scripts/parse_abl.py` 将两版 ABL 解包到系统临时目录，再以 `pefile`/Capstone 只读检查 PE 头、`.text` 及关键地址。OS4 解包 PE 与仓库现有 `out/abl-os4/pe_fv0__48_lz_0__78_1c.efi` 的 SHA-256 一致。
- 另核对 OS4 包内 `abl.img` 与 `device_dump/abl_a.img`：转储前 401,408 字节与包内镜像相同，余下填充区全 0。
- 以上是静态分析；未运行手机、UEFI 或 fastboot，也未修改镜像或分区。

## 2. OS4/OS5 镜像对照

| 镜像 | OS4 字节 | OS5 字节 | SHA-256 是否相同 |
|---|---:|---:|---|
| `abl.img` | 401,408 | 401,408 | 否 |
| `aop_config.img` | 28,672 | 28,672 | 否 |
| `aop.img` | 335,872 | 335,872 | 否 |
| `boot.img` | 100,663,296 | 100,663,296 | 否 |
| `devcfg.img` | 61,440 | 61,440 | 否 |
| `dtbo.img` | 25,165,824 | 25,165,824 | 否 |
| `featenabler.img` | 106,496 | 106,496 | 否 |
| `hyp.img` | 1,564,672 | 1,642,496 | 否 |
| `imagefv.img` | 16,384 | 16,384 | 否 |
| `init_boot.img` | 8,388,608 | 8,388,608 | 否 |
| `keymaster.img` | 425,984 | 425,984 | 否 |
| `qupfw.img` | 61,440 | 61,440 | 否 |
| `shrm.img` | 139,264 | 139,264 | 否 |
| `tz.img` | 4,100,096 | 4,141,056 | 否 |
| `uefi.img` | 3,092,480 | 3,198,976 | 否 |
| `uefisecapp.img` | 200,704 | 200,704 | 否 |
| `vbmeta_system.img` | 8,192 | 8,192 | 否 |
| `vbmeta.img` | 8,192 | 8,192 | 否 |
| `vendor_boot.img` | 100,663,296 | 100,663,296 | 否 |
| `xbl_config.img` | 225,280 | 229,376 | 否 |
| `xbl.img` | 1,101,824 | 1,114,112 | 否 |

仅 `hyp.img`、`tz.img`、`uefi.img`、`xbl_config.img`、`xbl.img` 的长度发生变化；其余 16 对虽然长度相同，哈希仍不同。长度相同不代表内容或行为相同。

### 2.1 关键文件 SHA-256

| 镜像 | OS4 SHA-256 | OS5 SHA-256 |
|---|---|---|
| `abl.img` | `b5beaf94dd9ee4563ca1af9e31934dcb049bd8c2dc6737fb028de43a8f87bc39` | `6d98dcb402b6be3d3fba3125a42a53141cdc4ac4921a6945c843b8c36e36fa81` |
| `uefi.img` | `fd47d84f130dd3b050a55f382fc0c05ee21f9f5096923d61440fe488a387965a` | `7fa05a756880a79aacfee18b2ac8395dbdc63f4dcaaa69de59ca615c7714c093` |
| `xbl.img` | `9c3599224c1ecd6dcccb300fc82487d8a17fc55001a2a5b48b5e317d92a51c47` | `5ed18d38c453ba8cf08cfd77ca6121e9e54cf4afc7cba55128b177dce6cda8b2` |
| `xbl_config.img` | `cb56a9314ce7b9f879b21d7a3f80e1d1337fb8ba19800be9c4ce5ebffef26085` | `526e5cf2d33d04e942554213e9b353908fbb5f8e74711f386cc5334cc25e3355` |
| `tz.img` | `5fc1b9413820222b44370999762ea51df3f04f7bfd5b8c712682d2dba22ba667` | `8f686f9ccebb7eee58739a8f7859a1c8d8edb75889c8a81acdd758a2ebece34e` |
| `imagefv.img` | `3b56a8dcfaaa395e3fdc5dbba9f5d31b73768e801f2b6e560ebc7c2c321d538d` | `9064e9024dc20e8646c3a6ea936bedb92b26017f97e316d8c21fe73851a5c8ca` |
| `uefisecapp.img` | `84ff174c99faf280d0a0ce9d591721f9205309262afdf194f3fc988a56ccbf5e` | `890a184e8bb9ca379568dfcc2015dc6d143c7c52f52ed15a323aeb6bd50f34a4` |
| `vbmeta.img` | `ffadb80c9b9b33d807b5e5c76964d17d7d41297a827c3716b7ca36927bcfa550` | `cd5148ff7597de88df982e2a037770b7ac657f3c9651b9f67a677b9d5b80dae6` |

> 注：哈希清单逐项以本地 `Get-FileHash` 原始输出复核。

### 2.2 ABL 解包体量与关键字符串

| 项 | OS4 | OS5 |
|---|---:|---:|
| 解包出的 ARM64 PE | 1,011,712 B | 757,760 B |
| `.text` 范围/长度 | `0x1000–0xd5000` / `0xd4000` B | `0x1000–0x96000` / `0x95000` B |
| PE SHA-256 | `aae2382ca475f79ac95d05fc1ce44c7275abdd7c0ba5415db6ed340395d5a6ca` | `ad7109a45f859027a9b9cf7f05d2ed5a5d093708bb64a595b71597f3867e5439` |

两版都检索到 `IsAllowUnlock`、`save unlock auth`、`clear unlock auth`、`verify pass in unlock!`、`device is unlock,do not allow boot!`、`androidboot.device.authstate=`、`secure` 和 `hedgehog`。**OS5 的关键代码地址与 OS4 不同；不应使用 OS4 的硬编码 RVA 去读 OS5。**

## 3. “允许解锁”与“当前已解锁”

### 3.1 `IsAllowUnlock`：许可/能力字段

| 版本 | 读与日志 | 写入来源（静态代码） |
|---|---|---|
| OS4 | `0xa8954` 读取 `[x19+0x1e8]`，随后打印 `IsAllowUnlock is %d` | `0xa88f8` 使用 UTF-16 字符串 `frp`（`0xc9ae8`）查找记录；成功路径从返回数据取最后一个字节、`& 1`，在 `0xa8a44` 写入 `[x19+0x1e8]`。此处 `x19` 指向 `0xf5000` 基址。 |
| OS5 | `0x69834` 读取 `[x19+0x408]`，随后打印同名字段 | `0x697d8` 使用 UTF-16 `frp`（`0x8af42`）查找记录；成功路径取最后字节、`& 1`，在 `0x69924` 写入 `[x19+0x408]`。此处 `x19` 指向 `0xb7000` 基址。 |

**可确认**：ABL 把 `frp` 命名记录末字节的 bit 0 写入并报告为 `IsAllowUnlock`。OS4 装载路径见 [`docs/27-os4-frp-record-loader.md`](27-os4-frp-record-loader.md)：经变量/记录存储句柄查找，并非直接按 GPT 分区名打开；本机分区清单没有物理 `frp` 项。**尚不能确认**：命中记录的最终持久后端、该 bit 的厂商完整业务语义，以及它是否还有其他消费者。

### 3.2 启动时的当前锁态与鉴权结果

两版的拒绝控制流结构相同：

- OS4：当前状态 helper 返回值放入 `w19`（调用点 `0x781e0`，helper `0x41200`）；auth 失败路径设置 `w21`，调用验签例程后根据结果决定是否清零；最终 `0x78564` 检查 `w21`，`0x78568` 检查 `w19`。两者均为非零时进入打印 `device is unlock, do not allow boot!` 的拒绝路径。
- OS5：对应状态值由 `0x3aed0` 调用 `0x1d908` 后放入 `w19`；auth 失败结果经相应路径传至 `w21`；最终 `0x3b244` 检查 `w21`，`0x3b24c` 检查 `w19`，两者非零时打印同一拒绝信息。
- OS4 状态 helper `0x41200` 的字节来源与静态写入点已补充追踪，见 [`docs/26-os4-lock-state-upstream.md`](26-os4-lock-state-upstream.md)：一组来自 `RWDeviceState` 返回的整块状态缓冲，另一组是 ABL 运行时标志；实际设备后端及运行时状态仍未验证。OS5 `0x1d908` 返回值的底层来源仍未完整追到设备/安全存储字段。
- 两版 auth 例程都以 `secure` 为记录名、处理 `0x400` 字节数据并分配 `0x800` 字节缓冲；OS4 在 `0xa8d60` 调用 `0x15950`，OS5 在 `0x69c60` 调用 `0xc388`，两版均有 `hedgehog` 相关引用。OS4 的 RSA-2048 细节已有 `docs/08` 证据；本轮未把 OS5 的 verifier 内部实现完整反汇编到密码算法层，因此 OS5 只记为结构相符、密钥引用存在。

### 3.3 结论边界

| 概念 | 本轮静态证据 | 不能混同为 |
|---|---|---|
| `IsAllowUnlock` | 从 `frp` 命名记录的末字节 bit 0 派生并存入状态字段 | 当前设备已解锁 |
| `w19` 当前状态输入 | 独立 helper 返回；在拒绝分支与 `w21` 一起使用 | `IsAllowUnlock` |
| `w21` auth 结果 | 记录读取/鉴权失败相关状态 | 单纯的解锁许可 |
| 解锁票据校验 | `secure` 数据和 `hedgehog` 验证路径 | 由许可位自动生成或替代 |

因此，**“允许执行解锁流程”不等于“设备已经解锁”，更不等于鉴权票据有效**。本轮未发现 `IsAllowUnlock` 代替 `secure` 验签、或被直接用于最终 `w19 && w21` 拒绝条件的证据；这不是对全部 ABL/UEFI 消费点的穷尽证明。

## 4. 已完成与未完成

### 已完成（本地可复核）

- 21 对 OS4/OS5 镜像的长度与 SHA-256 对照；确认全数不同。
- 两版 ABL 的 PE/`.text` 大小、关键字符串位置和许可字段写入路径。
- 两版在启动拒绝路径中将当前状态与 auth 结果分开检查。
- OS4 包内 ABL 与设备转储 ABL 的有效镜像部分一致。

### 未完成（不应据此下结论）

- OS4/OS5 的 UEFI、XBL、`xbl_config`、TZ、`uefisecapp` 逐函数语义差分；目前只有镜像级 hash/大小结果。
- `frp` 命名记录的实际后端、bit 0 的官方定义及其他消费者；OS4 的本地查找路径见 `docs/27`。
- OS5 `0x1d908` 状态返回值的底层来源；OS5 `0xc388` verifier 的完整实现及算法级验证。
- OS4 `SecurityFlag` 的运行时取值、VerifiedBootDxe 实际采用的 `devinfo` / RPMB 后端，以及 `0x0d/0x0e` 的厂商字段语义。
- 运行时实际变量后端、熔丝值、当前设备是否与 OS4/OS5 包内镜像一致；这些需要设备侧读证。

## 5. 完整镜像 SHA-256 清单

| 镜像 | OS4 SHA-256 | OS5 SHA-256 |
|---|---|---|
| `abl.img` | `b5beaf94dd9ee4563ca1af9e31934dcb049bd8c2dc6737fb028de43a8f87bc39` | `6d98dcb402b6be3d3fba3125a42a53141cdc4ac4921a6945c843b8c36e36fa81` |
| `aop_config.img` | `f5338e3d5db5a49fbf403474644c41022c1c776fb71b450034331574736fd840` | `e9ad1c20a177530c917512dd5807eab3a5e8016ba9a5bfa0236239c528702021` |
| `aop.img` | `b7384ab6dbe3a20a8187dd49ecd4d9b926aa4ee2305cd681913e792aff453833` | `3f6652d0c073e70a942c96fc62b3a93e276df46da8f33bd498db312d3b861e9e` |
| `boot.img` | `9590ad9aa7674c2b4b14659f410b851f7c0d5f46c8b97cedffe90cf722e8c366` | `b6d0c3011c4884b1040da4c6aef241a4ec72ee772a45fc8f7e94d36a9fb7e17d` |
| `devcfg.img` | `9688553c7fa4f0299095bbc2c04792050aea81b2270565512b8a620831e521b4` | `25867eff6493103561ea8cca487773ca7bad5a2625ee1a4da9a447b4dd2b7cb4` |
| `dtbo.img` | `2252c334359d5828c9829bd255e2fb89e1e6fda7d1cb40d9e04de2bfd1ac218f` | `a96acf76ad77b281315e97484c63781d666bf29dc202f0b8b6671bc3b825c5f6` |
| `featenabler.img` | `b8e1f8b7e8bead24178d61fe07d6a27b537aa63cfa7cac85e08b9eeee498e24b` | `a6d0f55f8ac1f5a84003a1aba35c23e32ae135464fdb6ad70ad09bbeb6f2fd05` |
| `hyp.img` | `bef399185471e016b280cdd76fea24abdda5dc5be96a94c158193eea43e59ea6` | `ca923c2b089fea94edc487b4692bce740a41d70f90a96ec89c2d3b6fd8fef1a8` |
| `imagefv.img` | `3b56a8dcfaaa395e3fdc5dbba9f5d31b73768e801f2b6e560ebc7c2c321d538d` | `9064e9024dc20e8646c3a6ea936bedb92b26017f97e316d8c21fe73851a5c8ca` |
| `init_boot.img` | `b9ac0d4f86d9bdc4d24f223d4e2986e17a94b57bb62c536d513c824945da148f` | `49d0196a36d479eed9311f836aca02f5d3afcd21cfc2449d98de4b22f4f07ef8` |
| `keymaster.img` | `65a286448b0b1df3414c42eb924efc2b733aa06b6f73152133cfe0e13a9e2693` | `8fd56998473cf9c641bc315a85e28d0d961b041b91827dcae6deca2ffbeb68c0` |
| `qupfw.img` | `5d41c656c18cfe0c2acf0cd234a1919cacc4672c54ce08882d845239f2dd07d6` | `036a2ba22dfba880eb960cc538e87ebf107ba168047255c04b593f157e82f949` |
| `shrm.img` | `0c05419381032daf69aaa3a97c14569080b65ccde5a616621d80309b14b28063` | `d38bba8c1ee05fa753e9142c180cd8a11ec7f2f4ac5a4049d2ce116f84c94324` |
| `tz.img` | `5fc1b9413820222b44370999762ea51df3f04f7bfd5b8c712682d2dba22ba667` | `8f686f9ccebb7eee58739a8f7859a1c8d8edb75889c8a81acdd758a2ebece34e` |
| `uefi.img` | `fd47d84f130dd3b050a55f382fc0c05ee21f9f5096923d61440fe488a387965a` | `7fa05a756880a79aacfee18b2ac8395dbdc63f4dcaaa69de59ca615c7714c093` |
| `uefisecapp.img` | `84ff174c99faf280d0a0ce9d591721f9205309262afdf194f3fc988a56ccbf5e` | `890a184e8bb9ca379568dfcc2015dc6d143c7c52f52ed15a323aeb6bd50f34a4` |
| `vbmeta_system.img` | `867d7e3ff5073e8e367b1caa532ae9ee9bfc856af1a67e678c58cb7c59cc1151` | `812b65246bb4757a8f4964934df97a9c5f0296dfd1d453d3808de2c9fee151bd` |
| `vbmeta.img` | `ffadb80c9b9b33d807b5e5c76964d17d7d41297a827c3716b7ca36927bcfa550` | `cd5148ff7597de88df982e2a037770b7ac657f3c9651b9f67a677b9d5b80dae6` |
| `vendor_boot.img` | `6f0a3ea24ab7c177a39f10e64a90c54654a4ca1ab196d3206f599f7443dec0ba` | `6acecd71fc56bf13358c0e16ea8b6563501b250f0aa85b3aaaa903ac66b123ae` |
| `xbl_config.img` | `cb56a9314ce7b9f879b21d7a3f80e1d1337fb8ba19800be9c4ce5ebffef26085` | `526e5cf2d33d04e942554213e9b353908fbb5f8e74711f386cc5334cc25e3355` |
| `xbl.img` | `9c3599224c1ecd6dcccb300fc82487d8a17fc55001a2a5b48b5e317d92a51c47` | `5ed18d38c453ba8cf08cfd77ca6121e9e54cf4afc7cba55128b177dce6cda8b2` |

## 6. 复核命令

```powershell
Get-FileHash out/images/os4/abl.img,out/images/os5/abl.img -Algorithm SHA256
python scripts/parse_abl.py out/images/os4/abl.img <TEMP_OS4>
python scripts/parse_abl.py out/images/os5/abl.img <TEMP_OS5>
```

`<TEMP_OS4>` / `<TEMP_OS5>` 应为独立临时目录。此报告不要求写入 repo 内的解析产物。
