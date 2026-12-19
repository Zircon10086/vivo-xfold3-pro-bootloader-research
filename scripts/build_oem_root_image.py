#!/usr/bin/env python3
"""Build a 2,347,008-byte oem partition image for the persistent-root experiment.

Takes the official OS4 oem image (with AVB footer + signed embedded vbmeta at
0x229000) and replaces:
  * [0, 0x229000)  -> out/oem_new.img (oem.prop with ro.debuggable=1/ro.secure=0,
                      hash tree recomputed, FEC left original)
  * [0x229000, +0x540) -> a new **alg=0 (no signature)** embedded vbmeta whose
                      hashtree descriptor root matches the new tree.
The AVB footer at 0x23c000 stays unchanged (vbmeta_offset=0x229000, vbmeta_size=0x540).

Why this is expected to pass: vivo's libfec (fec_open -> parse_vbmeta_from_footer)
calls avb_vbmeta_image_verify(vbmeta, size, NULL, NULL) and accepts result < 2.
libavb returns 1 for algorithm_type NONE, and 0 for a self-signed vbmeta whose
embedded public key verifies it. No caller-side public-key anchoring was found.
(The device is currently unbootable; this image is UNTESTED.)

Layout checks required by libavb before the algorithm check:
  auth_data_size % 64 == 0, aux_data_size % 64 == 0, 256+auth+aux <= vbmeta_size.
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFICIAL = os.path.join(ROOT, "out", "recovery", "oem_official_OS4.img")
MODIFIED_PREFIX = os.path.join(ROOT, "out", "oem_new.img")
OUTDIR = os.path.join(ROOT, "out", "persistent_root_plan")

OLD_ROOT = bytes.fromhex("02f7c4d0008a6b8aea0564fd93d9413f3b4b92dd614be5442e0fda4a8ec88008")
OLD_SALT = bytes.fromhex("aee087a5be3b982978c923f566a94613496b417f2af592639bc80d141e34dfe7")
NEW_ROOT = bytes.fromhex("807d8033b4b48f060e78e68372f746c0948d9aad51577036d0a1995424ac2a02")


def build():
    off = open(OFFICIAL, "rb").read()
    assert len(off) == 0x23D000
    mod = open(MODIFIED_PREFIX, "rb").read()
    assert len(mod) == 0x229000

    # --- extract the original hashtree descriptor (tag 1, 232 bytes) from embedded vbmeta
    src = bytearray(off[0x229000:0x229000 + 0x540])
    assert src[:4] == b"AVB0"
    # original embedded vbmeta: header 0x100 + auth 0x140 -> aux (descriptors) at 0x240
    descs = bytearray(src[0x240:0x240 + 248])
    assert descs[:8] == struct.pack(">Q", 1), descs[:8].hex()  # tag 1 = hashtree
    root_off = 16 + 164 + 3 + 32
    assert descs[root_off - 32:root_off] == OLD_SALT
    assert descs[root_off:root_off + 32] == OLD_ROOT
    descs[root_off:root_off + 32] = NEW_ROOT

    # --- build new alg=0 vbmeta (same 0x540 slot, aux aligned to 64)
    new = bytearray(0x540)
    new[0:4] = b"AVB0"
    struct.pack_into(">II", new, 4, 1, 0)          # required libavb version 1.0
    struct.pack_into(">QQ", new, 0x0C, 0, 256)     # auth=0, aux=256 (multiple of 64)
    struct.pack_into(">I", new, 0x1C, 0)           # algorithm NONE
    struct.pack_into(">QQ", new, 0x60, 0, 248)     # descriptors offset/size (offset rel. aux block)
    struct.pack_into(">Q", new, 0x70, 0)           # rollback_index
    struct.pack_into(">II", new, 0x78, 0, 0)       # flags, rollback_index_location
    new[0x80:0x80 + 48] = src[0x80:0x80 + 48]      # release_string (NUL terminated)
    new[0x100:0x100 + 248] = descs

    img = bytearray(off)
    img[:0x229000] = mod
    img[0x229000:0x229000 + 0x540] = new

    os.makedirs(OUTDIR, exist_ok=True)
    out_img = os.path.join(OUTDIR, "oem_rooted_alg0vbmeta_OS4.img")
    out_vb = os.path.join(OUTDIR, "vbmeta_embedded_alg0_OS4.bin")
    open(out_img, "wb").write(img)
    open(out_vb, "wb").write(new)
    print("image", out_img, len(img), hashlib.sha256(img).hexdigest())
    print("vbmeta", out_vb, len(new), hashlib.sha256(new).hexdigest())


if __name__ == "__main__":
    build()
