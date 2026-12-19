# 43 · `vivo_bsp unlock_vivo` 的输入面与 unlock2 前缀拷贝初查（离线）

> **2026-12-17 真机更正**：本文 §3/§4 把 `sub w8,w20,#0x300; cmn ...,#0x100/0xff; b.hi/hs` 读成“len>0x200、无上界”是**错误**的。它实际是范围检查 **0x201 ≤ len ≤ 0x2FF**（前缀最多 0xFF），canary（sp+0x3e8）和 saved x30（sp+0x400）都不可达；`vivo_bsp unlock_vivo` 的前缀栈溢出路线在 OS6（以及同款检查的 OS4）上不可利用。真机证据与细节见文末 §6。

> 2026-12-15 19:34 左右，设备已不在 USB 上（fastboot/adb 均无设备，PnP 无 18D1/05C6/2D95）；本文件全为 ABL PE（`out/abl-os4/pe_fv0__48_lz_0__78_1c.efi`）静态分析，**未在真机验证**。

## 1. 事实：fastboot 命令分发器的参数约定

- 分发器在 0xa757c–0xa75d0（命令链表头 `0xf5230`，节点 `{next@0, name@8, namelen@0x10, handler@0x18}`；注册函数 0xa8b20，0xa88xx 处注册了一批命令）：
  - 找到前缀匹配后：`x0 = 命令字符串 + 匹配长度`（参数串）；`x1 = [0xf5218]`；`w2 = *(u32*)0xf5200`；`br x3`（handler）。
  - 命令字符串在 0xa73c0–0xa73cc 被强制在 `min(len,0x40)` 处截断（���64 字节）——所以 `vivo_bsp unlock_vivo` 的参数串本身不可能超过约 40 字节。
- `flash:` handler（0xa9b7c）使用：`w20 = w2`（数据长度）、`x21 = x1`（数据指针）、`x19 = x0`（分区名）；`0xa9bdc cbz x10`（x10=[0xf5218]，无数据则报 "No data to flash"）。因此 **[0xf5200] = 上次 download 数据的长度、[0xf5218] = 数据指针**（高度可信）。
- `download:` handler（0xac104）：解析 size 存到 `[0xf5000+0x1f8]`，与 `[0xf5228]`（max-download-size，0xa7e98 读/格式化，init 函数 0xa79b8 清零）比较；**未在本函数内看到把数据写进某个缓冲区**（实际数据接收应在 USB/fastboot 传输层，未定位；[0xf5200]/[0xf5218] 的写者未在 adrp+直接偏移扫描中找到，可能经结构体指针写入）。

## 2. `vivo_bsp unlock_vivo`（0xa8fc4）对缓冲区的使用

- 入口：`w19 = w2`（=[0xf5200]，下载数据长度）；`x0 = 0xf575a`（**硬编码全局缓冲区**，不是 x1）；`x2 = "hedgehog"`；调 `0xa8c64(buf=0xf575a, size=w19, keyset)`。
- `0xa8c64`：仅 `cmp w1,#0x200; b.hi`（**只要求 size>0x200，无上限**）；"hedgehog"→"unlock"；尾跳 `0x831a4(name, x0(buf), w19(size))`。
- 故若能让 [0xf5200] 变为 >0x200（需要 `download` 数据阶段的可控长度），且数据落在 0xf575a（或该处可控），就能让 `0x831a4` 的 `len` 远超 0x200。

## 3. `0x831a4` 的前缀拷贝（潜在栈越界，但受 canary 保护）

- 帧：`sub sp,#0x3f0`，canary 存 `sp+0x3e8`，返回前 `ldr x8,[sp+0x3e8]; bl 0x83634; b.ne fail`（0x834ec–0x83518，**有栈保护**）。
- 检查：0x83228–0x83238 只要求 `len > 0x200`（`len-0x201` 无符号≥0），**没有上界**；随后 `w20 = len - 0x200`，`memcpy(sp+0x1e0, buf, w20)`（0x8323c–0x8324c）。
- 布局：signature buf sp+0xe0（0x100），前缀 buf sp+0x1e0，另一 0x80 缓冲 sp+0x360（0x5ec3c 会重写），canary sp+0x3e8，saved x30 在 sp+0x400。
  - 若 `len-0x200 > 0x180` → 覆盖到 sp+0x360+；`>0x208` → 踩 canary；到 saved x30 需 `>0x220`。
  - 在 **不踩 canary** 的范围内（n≤0x208），可覆盖的 0x360 区域随后被 `0x5ec3c` 重写，暂未看到可直接利用的控制数据。
- 结论：存在**只检查下限、无上限的前缀 memcpy**，但当前路径下受栈 canary 限制；若要利用需（a）泄漏/绕过 canary，或（b）找到 n≤0x208 内可影响后续验签/控制流的局部变量（0x360 被重写；其它局部尚未逐段核对）。

## 4. 其它输入面

- `check_device_unlock_auth`（0x781c4）→`0x831a4("unlock2", buf, strlen(seed_token)+0x200)`：前缀是设备生成的 seed_token（长度固定，不溢出则系统正常启动；设备能启动说明它 ≤0x180），后 0x200 十六进制来自 `secure` 分区（由 `0x83e34` 读 0x400 字节）。只有写 `secure` 分区无法绕过 RSA，但 **`secure` 分区内容/记录长度是否被 `0x831a4` 直接信任** 仍值得在拿到持久 root 后验证。
- `vivo_bsp unlock_vivo` 第二段（SecureBootStatus 为真时）：0xa90d0–0xa91c4。0xa90d8–0xa90e4 的 `sub x8,x20,#0x300; cmn x8,#0x100; b.hi 0xa9134` 等价于 **size > 0x200**（无 0x300 上界；我此前误读，已更正）→ 之后从 `secure` 分区读 0x400，`memcpy(x19+0x400, 0xf575a, size)`（0x46f4，0xa91a8，size 为 fastboot 数据长度）。x19 在 0xa9164 被赋为 `0x21070(rec)` 的返回值（docs/39 认为是记录长度；但此处被当指针加 0x400，说明 0x21070 的返回值/语义需重核——见 §5）。无论如何，这一段在**第一道 RSA（`0xa8c64`→`0x831a4("unlock")`）通过之后**才到达，所以即使存在 size 驱动的越界，也是 post-auth，不能单独用来解锁。

## 5. 下一步（设备恢复/持久 root 后）

1. 验证 [0xf5200] 是否可由 fastboot `download:` 数据长度控制、[0xf5218]/0xf575a 的关系；若可控 → `vivo_bsp unlock_vivo` 可把任意长度数据喂给 `0x831a4`。
2. 精确核对 0x831a4 局部布局：除 0x360 外是否有可被 n≤0x208 覆盖且未被重写的指针/长度（如 0x1e0 后面的 0x... 局部），以及是否有 canary 泄漏（错误码/日志/缓冲区回显）。
3. 若前缀溢出不可用，再转向：`0x831a4` 的 Hex 解码循环（0x83250–0x832b4，固定 0x200 字符）、`0x5ec3c/0x1cfe0` 预检、以及 `0x83788` RSA 验签实现本身（docs/39 记：填充/哈希未逐行还原）。
4. 持久 root 后写 `secure` 分区为构造数据做 fuzz/边界测试（注意设备可经 fastbootd 回刷恢复，前提是先做 `out/persistent_root_plan/README.md` 的自恢复保险）。

## 6. 2026-12-17 真机复核（OS6 ABL，设备 <serial>）

- OS6 对应检查在 `0x43d8c`：`sub w8,w20,#0x300; cmn w8,#0xff; b.hs 0x43da0`。按 32 位无符号进位分析，`b.hs` 只在 `0x201 ≤ len ≤ 0x2FF` 成立（`w8+0xff` 溢出 iff `w8` 落在 `0xFFFFFF01..0xFFFFFFFF`）；因此 `memcpy(sp+0x1e0, buf, len-0x200)` 的前缀长度上限是 **0xFF**，到不了 `sp+0x3e8` canary 和 `sp+0x400` saved x30。§4 第二段的 `sub x8,x20,#0x300; cmn x8,#0x100; b.hi` 同理是 0x201..0x2FF 范围检查。
- 真机测试：`download:00000410` 送入 0x410 字节载荷（偏移 0x208 故意把 canary 写成 `0x11111111`，偏移 0x220 写 saved x30 低 16 位 `0x7fe4`），再发 `vivo_bsp unlock_vivo`。设备返回 `FAIL check Signature Fail`，仍留在 fastboot（`unlocked:no`）。
- 判据：若 0x410 真的进入 memcpy，canary 检查会在 `0x44084` 跳到 `0x147c`；`0x147c` 是 `ldr w8,[sp,#0xc]; cbnz w8,0x14d0` 自旋，不会返回 FAIL。实际返回 FAIL → **0x410 在长度检查处被拒，memcpy 未执行**。此前 0x410“正确 canary 也返回 FAIL”的测试不能作为溢出成功的证据。
- 即使长度在 0x201..0x2FF 内进入 memcpy，拷贝量最多 0xFF，且前缀来自载荷前 `len-0x200` 字节，无法覆盖 canary / saved x30。`scripts/abl_unlock_payload.py` 生成的 0x410/0x422 载荷都会被该检查拒绝，仅留作记录。
- 本次还复核：`fastboot reboot-fastboot`、`oem reboot-recovery` 均返回 OKAY 但 fastbootd/recovery 不启动（顶层 vbmeta 校验失败阻断）；`set_active` 在锁态被拒；`vivo_bsp lock_vivo` 只清 devinfo 0x0d/0x0e 和内存标志。
