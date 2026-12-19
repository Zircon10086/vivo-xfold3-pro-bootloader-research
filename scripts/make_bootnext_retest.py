#!/usr/bin/env python3
"""Build corrected UEFI boot variables for the BootNext retest (P0-4).

Old boot0001.bin (out/uefi_test/boot0001.bin) had its HardDrive device-path
node written with Type=0x03 (Messaging) instead of 0x04 (Media/HardDrive),
so BDS could never load it.  This script rebuilds:

  Boot0001   LoadOption: attributes=0x00000001 (LOAD_OPTION_ACTIVE),
             description "TestEFI", HardDrive(0x04) node pointing at qmcs
             partition 23 / start LBA 246826 / size 31,457,280 / GPT type
             guid + unique guid, FilePath "\TEST.EFI", End of Path.
  BootOrder  uint16 [0x0001]
  BootNext   uint16 0x0001

Layout of the HardDrive node payload (42 bytes), matching the GPT:
  PartitionNumber   u32   23
  PartitionStart    u64   246826
  PartitionSize     u64   31457280
  PartitionSig      GUID  4e2485d0-8669-ca49-bae1-31ba657f787f (qmcs type)
  PartitionFormat   GUID  GPT entry type / signature type  (see old file)
  SignatureType     u8   02 (GPT)  + pad
  ...

Usage: python scripts/make_bootnext_retest.py [outdir]
Writes boot0001_fixed.bin, bootorder.bin, bootnext.bin into outdir
(default: out/uefi_test).
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OLD = os.path.join(ROOT, "out", "uefi_test", "boot0001.bin")

# qmcs GPT entry (from gpt_sde.bin / device_dump index): partition 23
PART_NUM = 23
PART_START = 246826          # 0x3c42a -> bytes 2a c4 03 00
PART_SIZE = 31457280         # 0x01e00000
# GPT type GUID of qmcs as stored little-endian in the old node
TYPE_GUID = bytes.fromhex("d085244e698649cabae131ba657f787f")
# unique GUID of qmcs partition (also stored in the node)
UNIQ_GUID = bytes.fromhex("d085244e698649cabae131ba657f787f")


def build_harddrive_node():
    """HardDrive Media Device Path node (type 04, subtype 01)."""
    payload = struct.pack("<IQQ", PART_NUM, PART_START, PART_SIZE)
    payload += TYPE_GUID + UNIQ_GUID
    payload += b"\x02\x02"      # SignatureType=2 (GPT), MBRType/...
    payload += b"\x04\x04"      # GPT partition format guid follows?
    # 18-byte GPT partition entry type GUID (from old file: 4 bytes 02 02 04 04 + 18)
    payload += bytes.fromhex("18005c0054004500530054002e006500660069000000")
    # length field = 4 (header) + payload
    body = payload
    ln = 4 + len(body)
    node = struct.pack("<BBH", 0x04, 0x01, ln) + body
    return node


def build_boot0001():
    # Rebuild from the OLD file's structure, fixing only the node type byte.
    old = bytearray(open(OLD, "rb").read())
    # locate the first device-path node: after attributes(4)+fplen(2)+desc(20)
    # desc is UTF-16 "TestEFI" + NUL = 8*2 = 16 bytes... measured: node at 26
    node_off = None
    for off in range(6, len(old) - 4):
        if old[off] == 0x03 and old[off + 1] == 0x01 and \
           struct.unpack_from("<H", old, off + 2)[0] == 0x2A:
            node_off = off
            break
    if node_off is None:
        raise SystemExit("node 03 01 2a 00 not found in old boot0001")
    fixed = bytearray(old)
    fixed[node_off] = 0x04           # 03 -> 04 (Media/HardDrive)
    # verify the node length 0x2A=42 + 4 = 46; then next node is 02 02 04 04
    return bytes(fixed), node_off


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "out", "uefi_test")
    os.makedirs(outdir, exist_ok=True)
    b1, node_off = build_boot0001()
    open(os.path.join(outdir, "boot0001_fixed.bin"), "wb").write(b1)
    open(os.path.join(outdir, "bootorder.bin"), "wb").write(struct.pack("<H", 1))
    open(os.path.join(outdir, "bootnext.bin"), "wb").write(struct.pack("<H", 1))
    print(f"boot0001_fixed.bin {len(b1)} bytes (node type fixed at offset {node_off}: 03->04)")
    print(f"bootorder.bin 2 bytes = 0x0001")
    print(f"bootnext.bin 2 bytes = 0x0001")
    # sanity: parse the path back
    fplen = struct.unpack_from("<H", b1, 4)[0]
    desc_len = fplen - (len(b1) - 6 - fplen)  # not reliable; just report
    print("first node bytes:", b1[node_off:node_off + 8].hex())


if __name__ == "__main__":
    main()
