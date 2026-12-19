#!/usr/bin/env python3
"""Build the OriginOS 7 (PD2337B 17.3.9.2) self-signed AVB set for the
avb_custom_key + relock (yellow) route.

Two variants are produced:

  Scheme A (minimal probe): vbmeta_A.img
    - top-level has NO descriptors, flags = HASHTREE_DISABLED (1)
    - only the public key / signature differ from stock
    - purpose: isolate the single unknown "does a locked ABL adopt the
      custom key?"  Nothing else is verified by ABL in this mode, so a
      boot result can be attributed to the key alone.

  Scheme B (OEM structure): vbmeta_B.img
    - all 7 OEM chain descriptors kept verbatim, flags = 0
    - top-level key/signature replaced with the custom key
    - init_boot embedded vbmeta re-signed with the custom key and its
      hash descriptor updated to cover the SukiSU-patched ramdisk
    - purpose: the real target.  Every chain partition except init_boot
      stays OEM-verified.

Both vbmeta images are padded to the 8192-byte stock size so a fastboot
flash overwrites the same byte range as the OEM image.

Inputs are read from device_dump/os7-baseline-20261219 (stock, slot a)
and out/sukisu_patched_os7 (SukiSU output, scheme B only).

Every descriptor written by this script has num_bytes_following rounded
up to a multiple of 8 -- the defect that produced the previous RED.
"""
import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DUMP = os.path.join(ROOT, "device_dump", "os7-baseline-20261219")
PATCHED = os.path.join(ROOT, "out", "sukisu_patched_os7")
OUT = os.path.join(ROOT, "out", "custom_key_route_os7")
os.makedirs(OUT, exist_ok=True)

STOCK_VBMETA = os.path.join(DUMP, "vbmeta_a.img")
STOCK_INIT_BOOT = os.path.join(DUMP, "init_boot_a.img")
PATCHED_INIT_BOOT = os.path.join(PATCHED, "init_boot_patched.img")


def u64be(b, o):
    return struct.unpack_from(">Q", b, o)[0]


def footer(d):
    t = d[-64:]
    if t[:4] != b"AVBf":
        raise ValueError("no AVBf footer")
    _, _, orig, vo, vs = struct.unpack_from(">IIQQQ", t, 4)
    return dict(orig=orig, vo=vo, vs=vs)


def vbheader(vb):
    auth, aux = struct.unpack_from(">QQ", vb, 12)
    alg = struct.unpack_from(">I", vb, 28)[0]
    po, ps = struct.unpack_from(">QQ", vb, 64)
    do, ds = struct.unpack_from(">QQ", vb, 96)
    flags = struct.unpack_from(">I", vb, 120)[0]
    return dict(auth=auth, aux=aux, alg=alg, po=po, ps=ps, do=do, ds=ds, flags=flags)


def desc_iter(vb):
    h = vbheader(vb)
    off = 256 + h["auth"] + h["do"]
    end = off + h["ds"]
    while off + 16 <= end:
        tag, nbf = struct.unpack_from(">QQ", vb, off)
        yield off, tag, nbf, vb[off + 16: off + 16 + nbf]
        off += 16 + ((nbf + 7) & ~7)


def key_blob(priv):
    n = priv.public_key().public_numbers().n
    bits = 2048
    kb = bits // 8
    n0inv = (1 << 32) - pow(n, -1, 1 << 32)
    if n0inv == (1 << 32):
        n0inv = 0
    rr = pow(2, 2 * bits, n)
    blob = struct.pack(">II", bits, n0inv) + n.to_bytes(kb, "big") + rr.to_bytes(kb, "big")
    assert len(blob) == 520
    return blob


def load_key():
    p = os.path.join(OUT, "custom_key_rsa2048.pem")
    if os.path.exists(p):
        priv = serialization.load_pem_private_key(open(p, "rb").read(), password=None)
    else:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        open(p, "wb").write(priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    return priv


def sign_vbmeta(hdr, aux, priv, auth_sz):
    h = hashlib.sha256(hdr + aux).digest()
    sig = priv.sign(h, padding.PKCS1v15(), asym_utils.Prehashed(hashes.SHA256()))
    assert len(sig) == 256
    auth = h + sig + b"\0" * (auth_sz - 32 - 256)
    return bytes(hdr) + auth + bytes(aux)


def round8(n):
    return (n + 7) & ~7


def validate_descriptors(vb, label):
    """Walk every descriptor and enforce the ABL's rule: nbf % 8 == 0."""
    ok = True
    for off, tag, nbf, _ in desc_iter(vb):
        if nbf % 8:
            print(f"  !! {label}: descriptor @{off:#x} tag={tag} nbf={nbf} NOT 8-aligned")
            ok = False
    h = vbheader(vb)
    end = 256 + h["auth"] + h["do"] + h["ds"]
    print(f"  {label}: descriptors_size={h['ds']} end={end:#x} alignment={'OK' if ok else 'FAIL'}")
    return ok


def verify_signature(vb, pub_blob):
    h = vbheader(vb)
    hdr = vb[:256]
    auth = vb[256:256 + h["auth"]]
    aux = vb[256 + h["auth"]: 256 + h["auth"] + h["aux"]]
    digest = auth[:32]
    sig = auth[32:288]
    if hashlib.sha256(hdr + aux).digest() != digest:
        return False
    pk = aux[h["po"]: h["po"] + h["ps"]]
    if pk != pub_blob:
        return False
    # RSA2048 PKCS#1 v1.5 SHA-256 verify using the public numbers from the blob
    bits, n0inv = struct.unpack_from(">II", pk, 0)
    n = int.from_bytes(pk[8:264], "big")
    m = pow(int.from_bytes(sig, "big"), 65537, n)
    em = m.to_bytes(256, "big")
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    return em == b"\x00\x01" + b"\xff" * (256 - 3 - len(prefix) - 32) + b"\x00" + prefix + digest


def build_scheme_a(priv, blob):
    d = open(STOCK_VBMETA, "rb").read()[:8192]
    h = vbheader(d)
    hdr = bytearray(d[:256])
    aux = bytearray(d[256 + h["auth"]: 256 + h["auth"] + h["aux"]])
    # no descriptors; zero the descriptor region up to the public key
    aux[0:h["po"]] = b"\0" * h["po"]
    struct.pack_into(">Q", hdr, 104, 0)          # descriptors_size = 0
    aux[h["po"]: h["po"] + h["ps"]] = blob        # public key
    struct.pack_into(">I", hdr, 120, 1)           # HASHTREE_DISABLED
    out = sign_vbmeta(bytes(hdr), bytes(aux), priv, h["auth"])
    out += b"\0" * (8192 - len(out))
    p = os.path.join(OUT, "vbmeta_A.img")
    open(p, "wb").write(out)
    print(f"[A] vbmeta_A.img  {len(out)} B  sha256={hashlib.sha256(out).hexdigest()}")
    validate_descriptors(out[:256 + h['auth'] + h['aux']], "A")
    print(f"  [A] signature verifies: {verify_signature(out[:256+h['auth']+h['aux']], blob)}")
    return out


def resign_init_boot(priv, blob):
    d = open(PATCHED_INIT_BOOT, "rb").read()
    f = footer(d)
    vo, vs = f["vo"], f["vs"]
    vb = bytearray(d[vo:vo + vs])
    if vb[:4] != b"AVB0":
        raise ValueError("embedded vbmeta not found at footer offset")
    h = vbheader(vb)
    off, tag, nbf, body = next(desc_iter(vb))
    if tag != 2:
        raise ValueError("first descriptor is not a hash")
    img_size = struct.unpack_from(">Q", body, 0)[0]
    pnl, sal, dl, flags = struct.unpack_from(">IIII", body, 40)
    pos = 116 + pnl
    salt = body[pos:pos + sal]
    digest = hashlib.sha256(salt + d[:f["orig"]]).digest()
    assert len(digest) == dl
    newbody = bytearray(body)
    struct.pack_into(">Q", newbody, 0, f["orig"])
    pos += sal
    newbody[pos:pos + dl] = digest
    vb[off + 16: off + 16 + nbf] = newbody
    # nbf unchanged: the descriptor length did not change, and the stock one was already 8-aligned
    assert nbf % 8 == 0
    # replace embedded public key
    po, ps = struct.unpack_from(">QQ", vb, 64)
    assert ps == 520
    vb[256 + h["auth"] + po: 256 + h["auth"] + po + ps] = blob
    signed = sign_vbmeta(bytes(vb[:256]), bytes(vb[256 + h["auth"]:]), priv, h["auth"])
    assert len(signed) == len(vb)
    img = bytearray(d)
    img[vo:vo + vs] = signed
    out = os.path.join(OUT, "init_boot_patched_resigned.img")
    open(out, "wb").write(img)
    print(f"[B] init_boot_patched_resigned.img  orig={f['orig']} digest={digest.hex()[:16]} "
          f"sha256={hashlib.sha256(img).hexdigest()}")
    validate_descriptors(signed, "B.init_boot")
    print(f"  [B] embedded signature verifies: {verify_signature(signed, blob)}")
    return bytes(img)


def build_scheme_b(priv, blob):
    d = open(STOCK_VBMETA, "rb").read()[:8192]
    h = vbheader(d)
    hdr = bytearray(d[:256])
    aux = bytearray(d[256 + h["auth"]: 256 + h["auth"] + h["aux"]])
    # Keep the 6 stock chain descriptors as the OEM wrote them, but change the
    # init_boot chain descriptor's public key to our custom key: its chained
    # vbmeta (init_boot_patched_resigned.img) is re-signed with the custom
    # key, and libavb compares the chain descriptor key byte-for-byte with the
    # chained vbmeta's public key.
    off = h["do"]
    end = h["do"] + h["ds"]
    replaced = 0
    while off + 16 <= end:
        tag, nbf = struct.unpack_from(">QQ", aux, off)
        if tag == 4:
            body = off + 16
            rbl, pnl, pkl, fl = struct.unpack_from(">IIII", aux, body)
            name = bytes(aux[body + 76: body + 76 + pnl])
            if name == b"init_boot":
                assert pkl == 520 == len(blob), (pkl, len(blob))
                aux[body + 76 + pnl: body + 76 + pnl + pkl] = blob
                replaced += 1
        off += 16 + ((nbf + 7) & ~7)
    assert replaced == 1, f"expected exactly one init_boot chain descriptor, got {replaced}"
    aux[h["po"]: h["po"] + h["ps"]] = blob
    # flags stay 0
    out = sign_vbmeta(bytes(hdr), bytes(aux), priv, h["auth"])
    out += b"\0" * (8192 - len(out))
    p = os.path.join(OUT, "vbmeta_B.img")
    open(p, "wb").write(out)
    print(f"[B] vbmeta_B.img  {len(out)} B  sha256={hashlib.sha256(out).hexdigest()}")
    core = out[:256 + h["auth"] + h["aux"]]
    validate_descriptors(core, "B")
    print(f"  [B] signature verifies: {verify_signature(core, blob)}")
    # Show chain descriptor keys and check init_boot uses our custom key
    for off, tag, nbf, body in desc_iter(core):
        if tag != 4:
            continue
        rbl, pnl, pkl, fl = struct.unpack_from(">IIII", body, 0)
        name = body[76:76 + pnl].decode()
        key = body[76 + pnl: 76 + pnl + pkl]
        tag_ok = (key == blob) if name == "init_boot" else True
        print(f"  [B] chain {name:14s} loc={rbl:<2d} key_sha256={hashlib.sha256(key).hexdigest()[:16]} "
              f"{'(custom)' if key == blob else '(OEM)'}{'' if tag_ok else ' !!WRONG'}")
    return out


def main():
    priv = load_key()
    blob = key_blob(priv)
    open(os.path.join(OUT, "avb_custom_key.bin"), "wb").write(blob)
    print(f"custom key blob sha256={hashlib.sha256(blob).hexdigest()}")
    print()
    build_scheme_a(priv, blob)
    print()
    build_scheme_b(priv, blob)
    print()
    if os.path.exists(PATCHED_INIT_BOOT):
        resign_init_boot(priv, blob)
    else:
        print(f"[B] patched init_boot not found yet: {PATCHED_INIT_BOOT}")
        print("     (run SukiSU on stock init_boot, then re-run this script)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
