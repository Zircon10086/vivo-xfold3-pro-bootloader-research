#!/usr/bin/env python3
"""Build the OS6 (PD2337B 16.2.18.6) self-signed AVB set for the
avb_custom_key + relock (yellow) route.

Inputs (out/images/os6):
  vbmeta.img, boot_patched_184424.img, init_boot_patched_184224.img
Outputs (out/custom_key_route_os6):
  custom_key_rsa2048.pem / avb_custom_key.bin
  vbmeta_new.img                  top-level vbmeta, self-signed, flags=1,
                                  chain keys for boot/init_boot replaced
  boot_patched_resigned.img       embedded vbmeta re-signed, hash updated
  init_boot_patched_resigned.img  same for init_boot

Notes:
- Chain descriptors for dtbo/pvmfw/recovery/vbmeta_system/vendor_boot are
  copied verbatim (OEM key), because those partitions are untouched.
- The embedded vbmeta of boot/init_boot is re-signed with our key; its
  hash descriptor is updated to the patched image's new orig size/digest.
"""
import hashlib, os, struct, sys
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OS6 = os.path.join(ROOT, "out", "images", "os6")
PAT = os.path.join(ROOT, "out", "sukisu_patched_os6")
OUT = os.path.join(ROOT, "out", "custom_key_route_os6")
os.makedirs(OUT, exist_ok=True)

BOOT = os.path.join(PAT, "boot_patched_184424.img")
INIT = os.path.join(PAT, "init_boot_patched_184224.img")
TOP = os.path.join(OS6, "vbmeta.img")


def u32be(b, o):
    return struct.unpack_from(">I", b, o)[0]


def footer(d):
    t = d[-64:]
    assert t[:4] == b"AVBf", "no AVBf footer"
    maj, mi, orig, vo, vs = struct.unpack_from(">IIQQQ", t, 4)
    return dict(maj=maj, mi=mi, orig=orig, vo=vo, vs=vs)


def desc_iter(vb, auth, do, ds):
    off = 256 + auth + do
    end = off + ds
    while off + 16 <= end:
        tag, nbf = struct.unpack_from(">QQ", vb, off)
        yield off, tag, nbf, vb[off + 16: off + 16 + nbf]
        off += 16 + ((nbf + 7) & ~7)


def key_blob(priv):
    n = priv.public_key().public_numbers().n
    bits = 2048
    kb = bits // 8
    inv = pow(n, -1, 1 << 32)
    n0inv = (1 << 32) - inv
    if n0inv == (1 << 32):
        n0inv = 0
    rr = pow(2, 2 * bits, n)
    blob = struct.pack(">II", bits, n0inv) + n.to_bytes(kb, "big") + rr.to_bytes(kb, "big")
    assert len(blob) == 520
    return blob


def load_or_make_key():
    p = os.path.join(OUT, "custom_key_rsa2048.pem")
    if os.path.exists(p):
        priv = serialization.load_pem_private_key(open(p, "rb").read(), password=None)
    else:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        open(p, "wb").write(priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    return priv


def sign_vbmeta(hdr, aux, priv, auth_sz=0x140, sig_sz=256):
    h = hashlib.sha256(hdr + aux).digest()
    sig = priv.sign(h, padding.PKCS1v15(), asym_utils.Prehashed(hashes.SHA256()))
    assert len(sig) == sig_sz
    auth = h + sig + b"\0" * (auth_sz - 32 - sig_sz)
    return bytes(hdr) + auth + aux


def replace_pk(vb, auth, aux, pk_blob):
    """Replace the public key bytes of a vbmeta in place (same length)."""
    po, ps = struct.unpack_from(">QQ", vb, 0x40)
    assert ps == len(pk_blob) == 520
    aux = bytearray(aux)
    aux[po:po + ps] = pk_blob
    return bytes(aux)


def rehash_desc(vb, auth, do, ds, data, orig_size, priv_blob, priv):
    """Update the AvbHashDescriptor inside an embedded vbmeta."""
    off = 256 + auth + do
    tag, nbf = struct.unpack_from(">QQ", vb, off)
    assert tag == 2, "first descriptor is not hash"
    body = vb[off + 16: off + 16 + nbf]
    img_size = struct.unpack_from(">Q", body, 0)[0]
    alg = body[8:40].split(b"\0")[0]
    pnl, sal, dl, flags = struct.unpack_from(">IIII", body, 40)
    pos = 116
    name = body[pos:pos + pnl]; pos += pnl
    salt = body[pos:pos + sal]; pos += sal
    digest = hashlib.sha256(salt + data[:orig_size]).digest()
    assert len(digest) == dl
    newbody = bytearray(body)
    struct.pack_into(">Q", newbody, 0, orig_size)
    newbody[pos:pos + dl] = digest
    vb2 = bytearray(vb)
    vb2[off + 16: off + 16 + nbf] = newbody
    # replace public key blob (offset is relative to aux data)
    po, ps = struct.unpack_from(">QQ", vb2, 0x40)
    assert ps == 520
    vb2[256 + auth + po: 256 + auth + po + ps] = priv_blob
    hdr = bytes(vb2[:256])
    authb = bytes(vb2[256:256 + auth])
    auxb = bytes(vb2[256 + auth:])
    # keep only header+auth+aux (original length)
    signed = sign_vbmeta(hdr, auxb, priv, auth_sz=auth)
    assert len(signed) == len(vb2), (len(signed), len(vb2))
    print(f"    hash desc: img_size {img_size} -> {orig_size}, digest {digest.hex()[:16]}")
    return signed


def resign_embedded(path, out_path, priv, priv_blob):
    d = open(path, "rb").read()
    f = footer(d)
    vo, vs = f["vo"], f["vs"]
    vb = d[vo:vo + vs]
    assert vb[:4] == b"AVB0"
    auth, aux = struct.unpack_from(">QQ", vb, 12)
    do, ds = struct.unpack_from(">QQ", vb, 96)
    newvb = rehash_desc(vb, auth, do, ds, d, f["orig"], priv_blob, priv)
    img = bytearray(d)
    img[vo:vo + vs] = newvb
    open(out_path, "wb").write(img)
    print(f"  {os.path.basename(out_path)}: orig={f['orig']} vo={vo} vs={vs} "
          f"sha={hashlib.sha256(img).hexdigest()[:16]}")


def build_top(priv, priv_blob):
    d = open(TOP, "rb").read()
    hdr = bytearray(d[:256])
    auth, aux = struct.unpack_from(">QQ", hdr, 12)
    do, ds = struct.unpack_from(">QQ", hdr, 96)
    assert len(d) >= 256 + auth + aux
    auxb = bytearray(d[256 + auth: 256 + auth + aux])
    desc_off = do
    # walk descriptors in auxb
    off = desc_off
    end = desc_off + ds
    replaced = 0
    out_descs = bytearray()
    # For boot/init_boot we replace the chain descriptor with a direct hash
    # descriptor over the re-signed patched image (no embedded-vbmeta trust
    # delegation).  The others stay chained to their OEM keys.
    # boot is NOT patched on the device (only init_boot is flashed; the
    # manager itself recommends init_boot for this GKI 6.1 device), so the
    # boot hash descriptor must cover the original OS6 boot image.
    patched = {
        b"boot": os.path.join(OS6, "boot.img"),
        b"init_boot": os.path.join(OUT, "init_boot_patched_resigned.img"),
    }
    while off + 16 <= end:
        tag, nbf = struct.unpack_from(">QQ", auxb, off)
        if tag == 4:
            body = off + 16
            rbl, pnl, pkl, flags = struct.unpack_from(">IIII", auxb, body)
            name = bytes(auxb[body + 76: body + 76 + pnl])
            keyoff = body + 76 + pnl
            if name in patched:
                assert pkl == 520
                img_path = patched[name]
                img = open(img_path, "rb").read()
                f = footer(img)
                orig = f["orig"]
                salt = salt_for(name)
                digest = hashlib.sha256(salt + img[:orig]).digest()
                body_len = 116 + pnl + len(salt) + len(digest)
                nbf2 = body_len
                total = 16 + ((nbf2 + 7) & ~7)
                chunk = bytearray(total)
                struct.pack_into(">QQ", chunk, 0, 2, nbf2)  # hash descriptor
                struct.pack_into(">Q", chunk, 16, orig)
                chunk[24:24 + 7] = b"sha256\0"
                struct.pack_into(">IIII", chunk, 24 + 32, pnl, len(salt),
                                 len(digest), 0)
                p = 16 + 116
                chunk[p:p + pnl] = name
                p += pnl
                chunk[p:p + len(salt)] = salt
                p += len(salt)
                chunk[p:p + len(digest)] = digest
                out_descs += chunk
                replaced += 1
                print(f"  {name.decode()}: chain -> hash desc (img_size {orig}, "
                      f"total {total})")
                off += 16 + ((nbf + 7) & ~7)
                continue
        total = 16 + ((nbf + 7) & ~7)
        out_descs += auxb[off:off + total]
        off += 16 + ((nbf + 7) & ~7)
    assert replaced == 2, f"expected 2 chain descriptors replaced, got {replaced}"
    po, ps = struct.unpack_from(">QQ", hdr, 0x40)
    assert ps == 520
    assert len(out_descs) <= po, (len(out_descs), po)
    auxb[0:len(out_descs)] = out_descs
    auxb[len(out_descs):po] = b"\0" * (po - len(out_descs))
    struct.pack_into(">Q", hdr, 0x68, len(out_descs))  # descriptors_size
    # replace top-level public key blob
    auxb[po:po + ps] = priv_blob
    # flags: HASHTREE_DISABLED = 1
    struct.pack_into(">I", hdr, 0x78, 1)
    # auth/aux sizes unchanged
    newd = sign_vbmeta(bytes(hdr), bytes(auxb), priv, auth_sz=auth)
    assert len(newd) == 256 + auth + aux
    # pad to the full vbmeta partition size (8192) so a fastboot flash
    # overwrites every byte exactly like the OEM image does
    part_size = len(d)
    assert part_size == 8192
    newd = newd + b"\0" * (part_size - len(newd))
    out = os.path.join(OUT, "vbmeta_new.img")
    open(out, "wb").write(newd)
    print(f"  vbmeta_new.img: {len(newd)} bytes, sha={hashlib.sha256(newd).hexdigest()[:16]}")


def salt_for(name):
    """Use the OEM salt from the original embedded vbmeta (keeps parity with
    the original descriptor; any fixed 32-byte salt is legal)."""
    path = os.path.join(OS6, name.decode() + ".img")
    d = open(path, "rb").read()
    f = footer(d)
    vo, vs = f["vo"], f["vs"]
    vb = d[vo:vo + vs]
    auth, aux = struct.unpack_from(">QQ", vb, 12)
    do, ds = struct.unpack_from(">QQ", vb, 96)
    off = 256 + auth + do
    tag, nbf = struct.unpack_from(">QQ", vb, off)
    assert tag == 2
    body = vb[off + 16: off + 16 + nbf]
    pnl, sal, dl, flags = struct.unpack_from(">IIII", body, 40)
    pos = 116 + pnl
    return body[pos:pos + sal]


def main():
    priv = load_or_make_key()
    priv_blob = key_blob(priv)
    open(os.path.join(OUT, "avb_custom_key.bin"), "wb").write(priv_blob)
    print("custom key blob sha256:", hashlib.sha256(priv_blob).hexdigest())
    print("[*] resigning embedded vbmeta")
    resign_embedded(INIT, os.path.join(OUT, "init_boot_patched_resigned.img"), priv, priv_blob)
    print("[*] building top-level vbmeta")
    build_top(priv, priv_blob)


if __name__ == "__main__":
    sys.exit(main())
