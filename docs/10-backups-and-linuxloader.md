# 10 · 备份清单与 LinuxLoader 补丁（第一步/第二步结果）

> 2026-11-30 18:35 · 目标：为 efisp 路线准备可回滚资产，并验证「本机 ABL 可提取、可 patch」

## 1. 备份清单（device_dump/）

| 文件 | 大小 | SHA256 |
|---|---|---|
| `devinfo.img` | 4,096 | `029ee32d6dc4c877be2205ea42cc002cc6378e6b7519c9c33cc9c11ee88fdc9b` |
| `uefivarstore.img` | 524,288 | `7e65f71404464dbbe2082b5f6941a45def4eb1e4dc832c9c6fc1937d89c9e52c` |
| `qmcs.img` | 31,457,280 | `3db9c9f665481b0678ff3f6d4a83689867e27da12b1dcc3031163ef4ac518452` |
| `persist.img` | 100,663,296 | `377c2079531cd4cb47524472ccac5b4564c265890c1e32612c1a23d1536c998c` |
| `abl_a.img` | 16,777,216 | `aad1b76e7a41cbcf7ea183f8c536109dcc2e5cf3aca7f04cfd89814a43e0c27e` |
| `uefisecapp_a.img` | 2,097,152 | `47bdd405df0b2544a41be6574b5f3d7ce67c0dc5d846f9109a6950a85e6f55f0` |

备份内容：
- `devinfo`：解锁状态位（当前 `0x0d=00 / 0x0e=00`）。
- `uefivarstore`：UEFI 变量库（含 ConIn/ConOut/ErrOut 等）。
- `qmcs`：FAT 分区（当前 0 个文件）。
- `persist`：96 MB，当前全 0（空）。
- `abl_a`：ABL/stock LinuxLoader 镜像（前 401,408 B 为 ELF 内 PE，其余 0 填充）。
- `uefisecapp_a`：UEFI 安全应用（含 VarstoreHackFlags）。

## 2. Stock LinuxLoader 提取

- 来源：`abl_a.img` 的 ELF → FV → PE，提取为 `out/LinuxLoader_pd2337_stock.efi`。
- 大小：1,011,712 B；SHA256 `aae2382ca475f79ac95d05fc1ce44c7275abdd7c0ba5415db6ed340395d5a6ca`。
- PE 节表：`.text` VA 0x1000 / raw 0x1000（VA 与文件偏移一致），`.data` 0xd5000，`.reloc` 0xf6000。
- 与本机 `abl_a.img` 前 401,408 字节的关系：ABL 镜像是该 PE 的压缩/封装；提取出的 PE 可直接作为 EFI 应用分析。

## 3. 解锁鉴权函数与补丁

### 3.1 函数

- `0xa8d60`：解锁鉴权检查（读取 `sec` 数据 → 分配 2048 B → 校验长度 0x400 → `0x15950`/`0x15070` RSA 验签 → 返回 `w0`，0 通过、非 0 失败）。
- 调用点：启动决策 `0x784c0`；失败且已解锁 → `device is unlock,do not allow boot!`（`0x785a8`）。

### 3.2 补丁

将函数入口 8 字节改为 `mov w0, wzr; ret`：

```
0xa8d60: e0 03 1f 2a    mov w0, wzr
0xa8d64: c0 03 5f d6    ret
```

- 原字节：`ff 03 01 d1 fe 57 02 a9`（`sub sp,sp,#0x40; stp ...`）。
- 补丁文件：`out/LinuxLoader_pd2337_norv.efi`；SHA256 `3d4674850c49ca88e1f616c5f430c0b6ec90f3714501d146be90bc74aea73ea5`。
- 反汇编验证：`a8d60: 2a1f03e0 mov w0,wzr` / `a8d64: d65f03c0 ret`。

### 3.3 预期效果

- 解锁鉴权恒返回“通过”；配合 `devinfo 0x0d/0x0e=1`，stock LinuxLoader 会走 `Device is unlocked, Skipping boot verification` 路径，不再触发 `device is unlock,do not allow boot!`。
- 该补丁是“最小改动”验证版：只改一个函数入口，不动 AVB/其他逻辑；后续如需要可再评估是否 patch `AvbSlotVerify` 返回值。

## 4. 下一步（尚未执行）

1. 验证该 patched PE 能否被自定义 BDS 作为 EFI 应用加载（需先解决 BDS 的 SM8650 适配）。
2. 准备 `qmcs` FAT 布局（Preload/BDS）与 `uefivarstore` 启动项（Boot####/BootNext）。
3. 所有写入前再次确认备份可回滚；首次试验只做“加载 Preload → chainload 原 BDS”的无害验证。
