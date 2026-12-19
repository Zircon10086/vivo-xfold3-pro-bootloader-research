#!/usr/bin/env python3
import hashlib, os, struct, sys
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFF = ROOT + r"\out\recovery\oem_official_OS4.img"
NEW = ROOT + r"\out\oem_new.img"
ALG0V = ROOT + r"\out\persistent_root_plan\vbmeta_embedded_alg0_OS4.bin"

official = open(OFF, "rb").read()
oem_new = open(NEW, "rb").read()
alg0v = open(ALG0V, "rb").read()
assert alg0v[0:4] == b"AVB0" and len(alg0v) == 0x540
descs = alg0v[0x100:0x100 + 248]
assert len(descs) == 248 and struct.unpack_from(">Q", descs, 0)[0] == 1, "descriptor not hashtree"
OLD_SALT = bytes.fromhex("aee087a5be3b982978c923f566a94613496b417f2af592639bc80d141e34dfe7")
NEW_ROOT = bytes.fromhex("807d8033b4b48f060e78e68372f746c0948d9aad51577036d0a1995424ac2a02")
root_off = 16 + 164 + 3 + 32
assert descs[root_off - 32:root_off] == OLD_SALT, "salt mismatch in descriptor"
assert descs[root_off:root_off + 32] == NEW_ROOT, "root mismatch in descriptor"
tree = oem_new[0x21d000:0x21d000 + 0x6000]
assert hashlib.sha256(OLD_SALT + tree[0:4096]).digest() == NEW_ROOT, "tree root does not match NEW_ROOT"
root_hex = NEW_ROOT.hex()
print("using salt@", root_off - 32, "root@", root_off, "root", root_hex)

# RSA key
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
n = key.public_key().public_numbers().n
e = key.public_key().public_numbers().e
kb = 2048 // 8
n_bytes = n.to_bytes(kb, "big")
inv = pow(n, -1, 1 << 32)
n0inv = (1 << 32) - inv
if n0inv == (1 << 32):
    n0inv = 0
rr = pow(2, 2 * 2048, n)
rr_bytes = rr.to_bytes(kb, "big")
blob = struct.pack(">II", 2048, n0inv) + n_bytes + rr_bytes
assert len(blob) == 520
print("e", e, "n0inv", hex(n0inv))

# header
hdr = bytearray(256)
hdr[0:4] = b"AVB0"
struct.pack_into(">II", hdr, 0x04, 1, 0)           # req major/minor
struct.pack_into(">QQ", hdr, 0x0c, 0x140, 0x300)    # auth, aux
struct.pack_into(">I", hdr, 0x1c, 1)               # alg SHA256_RSA2048
struct.pack_into(">QQQQQQQQQQ", hdr, 0x20,
                 0, 32,        # hash off/size
                 32, 256,      # sig off/size
                 248, 520,     # pk off/size
                 768, 0,       # pkmeta off/size
                 0, 248)       # desc off/size
struct.pack_into(">QII", hdr, 0x70, 0, 0, 0)       # rollback, flags, rollback loc
hdr[0x80:0x80 + len(b"avbtool 1.2.0")] = b"avbtool 1.2.0"

aux = descs + blob
assert len(aux) == 768
h = hashlib.sha256(bytes(hdr) + aux).digest()
sig = key.sign(h, padding.PKCS1v15(), asym_utils.Prehashed(hashes.SHA256()))
assert len(sig) == 256
auth = bytearray(0x140)
auth[0:32] = h
auth[32:32 + 256] = sig
vbmeta = bytes(hdr) + bytes(auth) + aux
assert len(vbmeta) == 0x540

# self-check with public key
key.public_key().verify(sig, h, padding.PKCS1v15(), asym_utils.Prehashed(hashes.SHA256()))
print("self-check signature OK; root used", root_hex)

open(ROOT + r"\out\persistent_root_plan\vbmeta_selfsigned_root807d.bin", "wb").write(vbmeta)
open(ROOT + r"\out\persistent_root_plan\selfsigned_rsa2048.pem", "wb").write(
    key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                      serialization.NoEncryption()))

img = bytearray(official)
img[0:0x229000] = oem_new[0:0x229000]
img[0x229000:0x229000 + 0x540] = vbmeta
# ensure footer untouched
assert img[-64:] == official[-64:] and img[-64:-60] == b"AVBf"
p = ROOT + r"\out\persistent_root_plan\oem_rooted_selfsigned_OS4.img"
open(p, "wb").write(img)
print("built", p, "size", len(img), "sha256", hashlib.sha256(img).hexdigest())
print("vbmeta sha256", hashlib.sha256(vbmeta).hexdigest())
print("header fields:", struct.unpack_from(">QQI", vbmeta, 0x0c), "pk_off", struct.unpack_from(">Q", vbmeta, 0x40)[0])
