#!/usr/bin/env python3
"""Unpack a vivo abl.img: ELF LOAD -> UEFI FV -> (LZMA) inner FV -> PE images.

Usage: parse_abl.py <abl.img> <outdir>
"""
import lzma
import os
import struct
import sys

MZ = b"MZ"
LZMA_GUID = bytes.fromhex("98584eee143959429d6edc7bd79403cf")

def u24(b, o):
    return b[o] | (b[o+1] << 8) | (b[o+2] << 16)

def walk_fv(data, outdir, depth=0, tag="fv"):
    idx = 0
    found = False
    while True:
        p = data.find(b"_FVH", idx)
        if p < 0:
            break
        found = True
        base = p - 0x28
        if base < 0 or base + 0x38 > len(data):
            idx = p + 1
            continue
        fvlen = struct.unpack_from("<Q", data, base + 0x20)[0]
        if fvlen <= 0 or base + fvlen > len(data):
            fvlen = len(data) - base
        fv = data[base:base + fvlen]
        print(f"{'  '*depth}[FV] {tag}{len(outdir)} off={base:#x} len={fvlen:#x}")
        off = 0x38
        # skip variable-length header extensions
        while off + 4 <= len(fv):
            size = u24(fv, off)
            stype = fv[off+2]
            if size < 4 or off + size > len(fv):
                break
            if stype == 0xFF:
                break
            body = fv[off+4:off+size]
            if stype == 0x01:  # EFI_FV_FILETYPE_RAW
                pass
            off += (size + 7) & ~7
        # FFS files start after header (use hdrlen from 0x30)
        hdrlen = struct.unpack_from("<H", fv, 0x30)[0]
        off = hdrlen
        while off + 24 <= len(fv):
            name = fv[off:off+16]
            if name == b"\x00" * 16:
                break
            ftype = fv[off+18] if False else fv[off+0x12]
            fsize = u24(fv, off + 0x14)
            if fsize < 24 or off + fsize > len(fv):
                break
            payload = fv[off + 0x18: off + fsize]
            print(f"{'  '*depth}  [FFS] off={off:#x} size={fsize:#x} type={ftype:#x} name={name.hex()}")
            walk_sections(payload, outdir, depth + 2, f"{tag}_{off:x}")
            off += (fsize + 7) & ~7
        idx = base + max(fvlen, 0x38)
        if not found:
            break
        break
    return found

def walk_sections(data, outdir, depth=0, tag="sec"):
    off = 0
    while off + 4 <= len(data):
        size = u24(data, off)
        stype = data[off+3]
        if size < 4 or off + size > len(data):
            break
        body = data[off+4:off+size]
        if body.startswith(MZ):
            name = os.path.join(outdir, f"pe_{tag}_{off:x}.efi")
            open(name, "wb").write(body)
            print(f"{'  '*depth}[PE] {name} size={len(body)}")
        elif stype == 0x02 and len(body) >= 24:  # GUIDed section
            guid = body[0:16]
            dataoff = struct.unpack_from("<H", body, 16)[0]
            if guid == LZMA_GUID:
                payload = body[max(0, dataoff - 4):]
                print(f"{'  '*depth}[guid-lzma] dataoff={dataoff:#x} clen={len(payload)}")
                try:
                    dec = lzma.decompress(payload, format=lzma.FORMAT_ALONE)
                    out = os.path.join(outdir, f"lzma_{tag}_{off:x}.bin")
                    open(out, "wb").write(dec)
                    print(f"{'  '*depth}  lzma -> {len(dec)} bytes -> {out}")
                    walk_fv(dec, outdir, depth + 1, f"{tag}_lz_{off:x}_")
                except Exception as e:
                    print(f"{'  '*depth}  lzma failed: {e}")
        elif stype == 0x01 and len(body) >= 5:  # compression
            ulen = struct.unpack_from("<I", body, 0)[0]
            ctype = body[4]
            payload = body[5:]
            print(f"{'  '*depth}[comp] type={ctype} ulen={ulen} clen={len(payload)}")
            if ctype == 2:
                try:
                    dec = lzma.decompress(payload, format=lzma.FORMAT_ALONE)
                    open(os.path.join(outdir, f"lzma_{tag}_{off:x}.bin"), "wb").write(dec)
                    print(f"{'  '*depth}  lzma -> {len(dec)} bytes")
                    walk_fv(dec, outdir, depth + 1, f"{tag}_lz_{off:x}_")
                except Exception as e:
                    print(f"{'  '*depth}  lzma failed: {e}")
        off += (size + 3) & ~3

def main():
    src, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    d = open(src, "rb").read()
    assert d[:4] == b"\x7fELF", "not ELF"
    e_phoff = struct.unpack_from("<I", d, 0x1c)[0]
    e_phnum = struct.unpack_from("<H", d, 0x2c)[0]
    e_phentsize = struct.unpack_from("<H", d, 0x2a)[0]
    segs = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        p_type, p_off, p_va, p_pa, p_fs, p_ms, p_fl, p_al = struct.unpack_from("<IIIIIIII", d, o)
        if p_type == 1:
            segs.append((p_off, p_fs, p_va))
            print(f"[ELF] LOAD off={p_off:#x} filesz={p_fs:#x} vaddr={p_va:#x}")
    if not segs:
        raise SystemExit("no LOAD segment")
    off, sz, va = segs[0]
    payload = d[off:off+sz]
    open(os.path.join(outdir, "load_segment.bin"), "wb").write(payload)
    walk_fv(payload, outdir, 0, "fv0_")

if __name__ == "__main__":
    main()
