# 48 · 离线复审：`avb_custom_key` + 自签 vbmeta + 回锁（yellow 锁定态）路线

> 2026-12-16 晚，纯离线静态分析（对象 `out/abl-os4/pe_fv0__48_lz_0__78_1c.efi`，与 `LinuxLoader_pd2337_stock.efi` 字节一致）。未连接设备、未改任何镜像。
> 起因：外部思路——先写 devinfo 解锁，`fastboot flash avb_custom_key <testkey.pkmd>` + 自签 vbmeta（flag=1，只禁 hashtree、不丢 cmdline），回锁后进入 yellow 锁定态，避免撞 unlock2。

## 0. 结论（本轮修正）

**代码层面成立，路线没有被判死；此前“基本判死”的结论过早，已撤回。** 剩余阻断全部依赖真机验证。

1. `avb_custom_key` 是 fastboot 虚拟分区（不占 GPT），数据存 devinfo 内存结构 `0xeac30+0xcc4`（长度）/`+0xcc8`（数据），上限 `0x800`。
2. **VB2 状态下 AVB 公钥校验确实读取 devinfo 里的自定义密钥**：`0x7a9c8` 先调 `0x76ad8` 取启动状态，返回 2（= `Is_VERIFIED_BOOT_2` 为真）时走 `0x43490` 读 devinfo 自定义密钥区并算 SHA-256；返回 1 才走 `GetCertFingerPrint` 老路径。摘要写入 AVB 校验结构 `0xd7000+0x12c` 槽位（`0x460` 起）参与公钥比对。
3. 自定义密钥校验入口 `0x7d100`（入参为启动态 0/1/2）以 `0x11390()` 为门，而 `0x11390` 在该镜像里是**恒返回 1** 的桩函数——即该分支本固件无条件开启，不依赖解锁态。boot 主流程在判定启动态后（unlocked=1 / YELLOW=2 / corrupt=3）都会调用 `0x7d100`。
4. 写入侧：`flash:` handler（0xa9b7c）在锁态直接 `Flashing is not allowed in Lock State`，必须先有解锁态（`0x41200` = `devinfo[0x0d] || 0xeb8f8`）。写函数 `0x42ef0` 检查 `0xd5378`（devinfo 内存有效性标志，正常初始化路径 0x42574 会清零）。
5. 回锁路径可用：`vivo_bsp lock_vivo`（0xa9480）清 unlock auth 后若 `0x41200()!=0` 会调 `0x41ae0(0,0)/(1,0)` 清 `devinfo[0x0d]/[0x0e]` 并清 `0xeb8f8/8f9`，即使 `0xa8d60` 清 auth 失败也继续——即能回到锁态。
6. 既有真机实验 TestC（自签名 vbmeta、devinfo 无 custom key）失败，与本路线不冲突：缺的正是 devinfo 里的自定义密钥；若写入 key 且 vbmeta 用该 key 签名，YELLOW 分支（state=2）校验通过后会显示 yellow 警告并放行（代码路径已见，未上机）。

## 1. 新确认的代码事实（ABL RVA）

| 项 | 位置 | 说明 |
|---|---|---|
| `avb_custom_key` 字符串（UTF-16） | 0xc9d1e | flash handler 分区名比较 |
| flash 专属分支 | 0xa9d90-0xa9db8 | 成功调 `0x42ef0(buf,len)`，失败 `Flashing avb_custom_key failed` |
| erase 分支 | 0xab1cc 附近 | `erasing avb_custom_key` / `Erasing avb_custom_key failed` |
| flash 锁态门 | 0xa9c40 → `0x41200` | 返回 0 → `Flashing is not allowed in Lock State` |
| 写入函数 | 0x42ef0 | len ≤ 0x800；写 `0xeac30+0x98`（数据）/`+0x94`（长度），再写 devinfo 分区 |
| 自定义密钥读取 | 0x43490 | 成功返回 `0xea000+0xcc8` 指针与 `0xea000+0xcc4` 长度；失败 `GetUserKey DeviceInfo not initalized` |
| 启动状态判定 | 0x76ad8 | `0x76a74`（vbmeta_a 存在性）为真 → 返回 2，否则 0；**返回值只有 0/2，恒不走状态 1**，故 `0x7a9c8` 的 GetCertFingerPrint 分支是死路径，自定义密钥分支（状态 2）是本机唯一有效路径 |
| 密钥摘要函数 | 0x7a9c8 | 状态==2 调 `0x43490` 取 key → SHA-256（32B）；状态==1 走 `GetCertFingerPrint` |
| 摘要消费点 | 0x7ca28 | hex 写入 `0xd7000+0x12c+idx*0x578+0x460`（受信公钥表槽位） |
| 公钥校验门 | 0x11390 | 恒返回 1 的桩（无条件开启自定义密钥路径） |
| 启动态枚举 | 0x77798-0x778e8 | `[x19,#0x438]`：1=unlocked（`0x7d100(1)`，日志 `Device is unlocked, Skipping boot verification` 0xc4684）；2=YELLOW（`0x7d100(0)`，日志 `Your device has loaded a different operating system...` 0xc0a52）；3=红/corrupt（`0x7d100(2)`，日志 `Your device is corrupt...` 0xbbda3）；0 或其它走后续兜底。三态都调 `0x7d100(state)` → `0x7c7f0` 做公钥校验 |
| 校验失败处理 | 0x7d100 → 0x7fb60 | 返回 0 走 SCM 复位（`0x16b50` 0xc380/0x1c9 → `0x1ee90`）；YELLOW（arg==2）额外显示警告屏并定时（0x7fb60 内 0x2710 毫秒循环） |
| 解锁门 | 0x41200 | `devinfo[0x0d] || 0xeb8f8` |
| 回锁 | 0xa9480 | 清 auth（失败继续）→ 清 `devinfo[0x0d]/[0x0e]`/`0xeb8f8/8f9` |

## 2. 与既有实验的关系

- docs/45 TestC（官方数据 + 自签名 alg=1 vbmeta）失败：devinfo 无 custom key，自定义密钥摘要为空/不匹配，bootloader 仍用 OEM 锚点 → 拒绝。写入 custom key 后该信任锚改为自定义密钥（YELLOW，锁态）。
- docs/17 阶段 1：写 devinfo 0x0d/0x0e=1 后每次重启被 `check_device_unlock_auth` 拒绝回 fastboot——恰好提供了刷写窗口（`getvar unlocked=yes`），刷完 `lock_vivo` 清 devinfo 恢复锁态。
- flag=1/flag=2 语义同 libavb：HASHTREE_DISABLED=1 保留 descriptor 与 cmdline 处理；VERIFICATION_DISABLED=2 跳过 descriptor（丢 cmdline）。vbmeta 里不写分区 hash 时 flag=1 足够。

## 3. 只能上机确认的点（本轮收手依据）

1. 写入 custom key 后，锁态启动是否真的走自定义密钥分支（`0x7d100`→`0x7c7f0`）并放行，即 YELLOW 是否出现——需真机启动观察 `ro.boot.verifiedbootstate`。
2. 写入流程完整性：`devinfo 0x0d/0x0e=1` → 重启进 ABL fastboot → `flash avb_custom_key` + 自签 vbmeta（flag=1）→ `lock_vivo` 清 devinfo；中间是否需要 fastbootd 自恢复保险（依赖此前 cmdline 注入 `flash.locked=0`）。
3. `0xd5378` 在正常 boot 后是否清零（代码推断为是，需 logfs/内存确认）。
4. `lock_vivo` 回锁后是否清除 custom key（`erasing avb_custom_key` 字符串出现在解锁/擦除路径，lock_vivo 内未见直接调用）。

以上均为设备实测项，离线反编译能做的已到此为止，按约定暂停。


