#!/usr/bin/env python3
"""构建一个 FAT16 镜像，目录结构为 EFI/BOOT/BOOTAA64.EFI，用于 qmcs 分区实验。

目的：验证 QcomBds 是否会把可写 FAT 卷上的 \\EFI\\BOOT\\BOOTAA64.EFI 枚举成启动项并执行。
背景：`out/uefi_unpack/pe_root_56180_gz0_8_342528_8.efi`（QcomBds）内含 UTF-16 字符串
      `BOOTAA64.EFI`（2 次）、`EFI\\BOOT`（2 次）与 `[QcomBds] Enumerating all boot options`、
      `[MountFatExt]`、`LoadFileFromVolume(Path: %s)`，并有
      `SetupMode Variable does not exist. Will not enable Secure Boot` 分支。

用法：
    python scripts/prepare_qmcs_efi.py out/uefi_test/test.efi out/qmcs_efi.img [size_bytes]

约束：单文件必须能放在一个簇（默认 4 KiB）内；EFI 应用应"设置一个标记后返回"，
     这样 BDS 会继续尝试下一个启动项，Android 仍能正常启动。
"""
import struct
import sys

SEC = 512
SPC = 8                 # 4 KiB 簇
CLUSTER = SEC * SPC
RESERVED = 1
NFATS = 2
ROOT_ENTRIES = 512
ATTR_DIR = 0x10
ATTR_ARCHIVE = 0x20


def _dir_entry(name11: bytes, attr: int, first_cluster: int, size: int) -> bytes:
    e = bytearray(32)
    assert len(name11) == 11
    e[0:11] = name11
    e[11] = attr
    struct.pack_into('<H', e, 26, first_cluster)
    struct.pack_into('<I', e, 28, size)
    return bytes(e)


def build(src_efi: str, dst: str, total_bytes: int) -> None:
    data = open(src_efi, 'rb').read()
    if len(data) > CLUSTER:
        raise SystemExit('EFI 文件 %d 字节，超过单簇 %d 字节' % (len(data), CLUSTER))

    total = total_bytes // SEC
    root_secs = (ROOT_ENTRIES * 32 + SEC - 1) // SEC
    clusters = (total - RESERVED - root_secs) // SPC
    fat_secs = ((clusters + 2) * 2 + SEC - 1) // SEC
    data_start = RESERVED + NFATS * fat_secs + root_secs
    clusters_actual = (total - data_start) // SPC
    if clusters_actual > 65524:
        raise SystemExit('超出 FAT16 上限')

    img = bytearray(total_bytes)

    bs = bytearray(SEC)
    bs[0:3] = b'\xEB\x3C\x90'
    bs[3:11] = b'MSDOS5.0'
    struct.pack_into('<H', bs, 11, SEC)
    bs[13] = SPC
    struct.pack_into('<H', bs, 14, RESERVED)
    bs[16] = NFATS
    struct.pack_into('<H', bs, 17, ROOT_ENTRIES)
    struct.pack_into('<H', bs, 19, 0)
    bs[21] = 0xF8
    struct.pack_into('<H', bs, 22, fat_secs)
    struct.pack_into('<H', bs, 24, 63)
    struct.pack_into('<H', bs, 26, 255)
    struct.pack_into('<I', bs, 28, 0)          # 隐藏扇区
    struct.pack_into('<I', bs, 32, total)      # 总扇区
    bs[36] = 0x80
    bs[38] = 0x29
    struct.pack_into('<I', bs, 39, 0x12345678)
    bs[43:54] = b'QMCS       '
    bs[54:62] = b'FAT16   '
    bs[510:512] = b'\x55\xAA'
    img[0:SEC] = bs

    # 簇分配：2=EFI 目录, 3=BOOT 目录, 4=文件数据
    fat = bytearray(fat_secs * SEC)
    struct.pack_into('<H', fat, 0, 0xFFF8)
    struct.pack_into('<H', fat, 2, 0xFFFF)
    for c in (2, 3, 4):
        struct.pack_into('<H', fat, c * 2, 0xFFFF)
    for i in range(NFATS):
        off = (RESERVED + i * fat_secs) * SEC
        img[off:off + len(fat)] = fat

    def cluster_off(c: int) -> int:
        return (data_start + (c - 2) * SPC) * SEC

    # 根目录：EFI/ 目录项
    root_off = (RESERVED + NFATS * fat_secs) * SEC
    img[root_off:root_off + 32] = _dir_entry(b'EFI        ', ATTR_DIR, 2, 0)

    # 簇2：EFI 目录（. .. BOOT）
    o = cluster_off(2)
    ents = (_dir_entry(b'.          ', ATTR_DIR, 2, 0)
            + _dir_entry(b'..         ', ATTR_DIR, 0, 0)
            + _dir_entry(b'BOOT       ', ATTR_DIR, 3, 0))
    img[o:o + len(ents)] = ents

    # 簇3：BOOT 目录（. .. BOOTAA64.EFI）
    o = cluster_off(3)
    ents = (_dir_entry(b'.          ', ATTR_DIR, 3, 0)
            + _dir_entry(b'..         ', ATTR_DIR, 2, 0)
            + _dir_entry(b'BOOTAA64EFI', ATTR_ARCHIVE, 4, len(data)))
    img[o:o + len(ents)] = ents

    # 簇4：文件内容
    o = cluster_off(4)
    img[o:o + len(data)] = data

    open(dst, 'wb').write(img)
    print('built %s size=%d fat_secs=%d clusters=%d data_start=%d efi=%d bytes'
          % (dst, total_bytes, fat_secs, clusters_actual, data_start, len(data)))


if __name__ == '__main__':
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    size = int(sys.argv[3]) if len(sys.argv) > 3 else 31457280
    build(sys.argv[1], sys.argv[2], size)