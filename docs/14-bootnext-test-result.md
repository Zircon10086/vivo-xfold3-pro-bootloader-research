# 14 · BootNext / Boot#### 直接加载试验记录（结果未决）

> 2026-11-30 19:10 · 已写入 qmcs + uefivarstore，设备重启正常，但测试 EFI 未被执行
> **勘误（2026-12-13）**：测试 EFI 的 HardDrive 设备路径节点类型错误。`BootNext` 重启后仍存在是观测事实，但不能据此断言 stock BDS 没有读取变量，或变量后端不是 `uefivarstore`；见本文件 §5 与 `docs/23` §4.B。

## 1. 试验内容

| 项 | 内容 |
|---|---|
| 测试 EFI | 自建 PE32+ AArch64，`UefiMain` 只做一件事：设置 UEFI 变量 `BootTestRan=0x52414E21`，然后返回 0 |
| qmcs | 重建为 FAT16（4 KiB 簇），根目录放 `TEST.EFI` |
| 变量库 | 新增 `Boot0001`（设备路径：qmcs 分区号 23、起始 LBA 246826、GUID `4e2485d0-…`、文件 `\TEST.EFI`）与 `BootNext=0x0001` |
| 写入 | uid0 进程内写 qmcs（31,457,280 B）与 uefivarstore（524,288 B），均返回成功 |

## 2. 结果

- 设备正常重启并进入 Android（`PD2337_A_14.0.18.7`）。
- 重启后 dump 变量库：
  - **导出的 `uefivarstore` 镜像中未见 `BootTestRan`**；若 UEFI 实际变量后端并非该分区，此项不能单独证明测试 EFI 未执行；
  - **`BootNext` 仍然存在且值未变** → 与启动管理器未消费该值相一致，但不能单凭此项确定变量视图/后端；
  - `Boot0001` 仍在。
- 变量库里也从未出现过 `BootCurrent` / `BootOrder`。

## 3. 结论

1. 本次实验**未能证明**本机 stock BDS 能否读取 `uefivarstore` 中的 `Boot####` / `BootNext`；设备路径错误使“测试 EFI 未执行”不能用于作出否定结论。
2. 「直接 Boot#### → patched LinuxLoader」这条路线在本机的适用性仍未确认，修正路径后的复测见 `docs/23` §4.B。
3. 网上“可以”的答复，很可能针对的是：ABL 本身带 GBL/efisp 加载逻辑的机型，或已经刷入 patched ABL 的设备；本机 ABL/XBL/UEFI 中都没有 `efisp` / `Preload` / `GBL` 相关字符串，也没有可用的 GBL 加载器。

## 4. 设备当前状态

- Android 正常启动，devinfo 锁定。
- qmcs 里现在是含 `TEST.EFI` 的 FAT16；本次未观察到测试 EFI 执行，但不能据此判定启动管理器不会读取该卷。
- uefivarstore 里多了 `TestVar`、`Boot0001`、`BootNext`；测试变量的运行期可见性尚未确认。
- 未做任何不可逆修改；备份仍在 `device_dump/`。

## 5. 后续可选

- 若仍想验证，可再加 `BootOrder=[0001]` 再试一次；但这会把“无 BootOrder”这个变量也排除，且失败时可能停在启动菜单/黑屏，回退只能靠 Android 启动后的 root（fastboot 锁态不可写）。风险高于收益。
- 更现实的结论：本机 efisp/GBL 路线需要 patched ABL 或厂商 GBL 漏洞，当前 OS4/ABL 不具备；建议回到临时 root / 用户态方案。

## 6. 勘误（2026-12-12 复核）：本次实验的启动项设备路径是错的

重新分析 `out/uefi_test/boot0001.bin`（92 B）后发现：

```
Offset 0: 01 01 00 00 | 46 00 | "TestEFI\0" | 03 01 2a 00 | 17 00 00 00 | 2a c4 03 00 ...
          Attributes  FilePathLen           ↑Type=0x03   ↑PartitionNumber=23  ↑PartitionStart=246826
```

- `Type=0x03` 是 **Messaging Device Path**；
- 而该节点负载的字段布局（`PartitionNumber` / `PartitionStart` / `PartitionSize` / 分区 GUID / GPT 与 GUID 签名类型，共 42 B）属于 **Media / HardDrive (04 类型)** 节点；
- 也就是说 **Type 应为 `0x04`**。BDS 解析到 `03` 时会按 ATAPI 节点解释，后面紧跟 `7f ff 04 00`（End of Path），因此**这个启动项即便被读到也无法加载**。

因此本文 §2/§3 的结论需要打折。本次可保留的观测事实是

- **重启后 `BootNext` 仍存在**；这与 BDS 没有看到该变量相一致，但单凭该观测尚不能最终判定变量后端。
- **观测期间 `uefivarstore` 分区哈希未变化**；这说明该分区未出现可见写入，不足以单独证明 UEFI 的活动变量后端。

不能成立的是「已证明 BDS 不会加载写在 `uefivarstore` 里的 `Boot####`」，也不能仅凭这次结果把变量后端定为 RPMB。修正后的复测安排见 [docs/23](23-progress-and-todo.md) §4.B。
