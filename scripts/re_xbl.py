#!/usr/bin/env python3
"""XBL (sbl1) 静态分析小工具.

用途:
  parse                   解析 xbl.img 里的 ELF 结构（QC 伪 ELF32 头 + 真 ELF64）
  dump  <va> <n>          反汇编 n 条指令
  funcs <va>              以 va 为锚点，向前找函数边界，向后列出该函数的 bl 目标与字符串引用
  callers <func_va>       在 text 段里扫描所有 bl 到 func_va 的调用点
  strings <regex>         扫描字符串并给出 VA

用法示例:
  python scripts/re_xbl.py parse
  python scripts/re_xbl.py funcs 0x1483f808
  python scripts/re_xbl.py callers 0x1483f000
"""
import re
import struct
import sys

import capstone

IMG = "device_dump/xbl_a.img"
# xbl.img 里真 ELF64 的起始文件偏移（前两个是 QC MBN 的伪 ELF32 头）
ELF_OFF = 0x2F574


class Xbl:
    def __init__(self, path=IMG, elf_off=ELF_OFF):
        self.path = path
        self.buf = open(path, "rb").read()
        self.base = elf_off
        b = self.buf
        if b[elf_off:elf_off + 4] != b"\x7fELF" or b[elf_off + 4] != 2:
            raise SystemExit("not an ELF64 at %#x" % elf_off)
        (self.entry,) = struct.unpack_from("<Q", b, elf_off + 0x18)
        phoff = struct.unpack_from("<Q", b, elf_off + 0x20)[0]
        phentsize = struct.unpack_from("<H", b, elf_off + 0x36)[0]
        phnum = struct.unpack_from("<H", b, elf_off + 0x38)[0]
        self.segs = []
        for k in range(phnum):
            t, fl, off, va, pa, fs, ms, al = struct.unpack_from(
                "<IIQQQQQQ", b, elf_off + phoff + k * phentsize
            )
            self.segs.append(dict(type=t, flags=fl, off=off, va=va, filesz=fs, memsz=ms))
        self.md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        self.md.skipdata = True
        self.md.detail = False

    # --- 地址换算 ---
    def va2off(self, va):
        for s in self.segs:
            if s["filesz"] and s["va"] <= va < s["va"] + s["filesz"]:
                return self.base + s["off"] + (va - s["va"])
        return None

    def off2va(self, off_abs):
        o = off_abs - self.base
        for s in self.segs:
            if s["filesz"] and s["off"] <= o < s["off"] + s["filesz"]:
                return s["va"] + (o - s["off"])
        return None

    def exec_segs(self):
        return [s for s in self.segs if (s["flags"] & 1) and s["filesz"]]

    def code(self, s):
        return self.buf[self.base + s["off"]: self.base + s["off"] + s["filesz"]]

    # --- 反汇编 ---
    def dump(self, va, count=60):
        for s in self.exec_segs():
            if s["va"] <= va < s["va"] + s["filesz"]:
                off = va - s["va"]
                for i, ins in enumerate(self.md.disasm(self.code(s)[off:], va)):
                    if i >= count:
                        break
                    print("%#012x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
                return
        print("VA %#x 不在可执行段" % va)

    def prologue_back(self, va, max_back=0x400):
        """向前找最可能的函数起点：stp x29,x30,[sp,#-N]! 或 sub sp,sp,#N 后接 stp x29,x30。"""
        text = None
        seg = None
        for s in self.exec_segs():
            if s["va"] <= va < s["va"] + s["filesz"]:
                text, seg = self.code(s), s
        if text is None:
            return None
        start = max(0, va - seg["va"] - max_back)
        end = va - seg["va"]
        cands = []
        ins_list = list(self.md.disasm(text[start:end], seg["va"] + start))
        for i, ins in enumerate(ins_list):
            # 函数典型开头
            if ins.mnemonic == "stp" and "x29, x30" in ins.op_str and "[sp, #-" in ins.op_str:
                cands.append(ins.address)
            elif ins.mnemonic == "sub" and ins.op_str.startswith("sp, sp"):
                if i + 1 < len(ins_list):
                    nxt = ins_list[i + 1]
                    if nxt.mnemonic == "stp" and "x29, x30" in nxt.op_str:
                        cands.append(ins.address)
            elif ins.mnemonic in ("ret", "brk"):
                cands.append(ins.address + 4)  # 可能是下一个函数起点
        return cands[-1] if cands else None

    def func_end(self, func_va, limit=0x2000):
        for s in self.exec_segs():
            if s["va"] <= func_va < s["va"] + s["filesz"]:
                off = func_va - s["va"]
                last_ret = None
                for ins in self.md.disasm(self.code(s)[off: off + limit], func_va):
                    if ins.mnemonic == "ret":
                        last_ret = ins.address + 4
                    if ins.mnemonic == "bl" and last_ret and ins.address > last_ret + 0x40:
                        # 已经越过函数尾很远仍未 ret 的独立代码块，保守停在上一个 ret
                        return last_ret
                return last_ret or (func_va + limit)
        return None

    def bl_targets(self, start, end):
        out = []
        for s in self.exec_segs():
            if s["va"] <= start < s["va"] + s["filesz"]:
                off = start - s["va"]
                for ins in self.md.disasm(self.code(s)[off: off + (end - start)], start):
                    if ins.mnemonic in ("bl", "b") and ins.op_str.startswith("#0x"):
                        tgt = int(ins.op_str[1:], 16)
                        out.append((ins.address, ins.mnemonic, tgt))
        return out

    def callers(self, target):
        out = []
        for s in self.exec_segs():
            for ins in self.md.disasm(self.code(s), s["va"]):
                if ins.mnemonic == "bl" and ins.op_str == "#0x%x" % target:
                    out.append(ins.address)
        return out

    def strings(self, pattern, minlen=4):
        out = []
        for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, self.buf):
            txt = m.group().decode("ascii", "ignore")
            if re.search(pattern, txt, re.I):
                va = self.off2va(m.start())
                out.append((va, txt))
        return out


def main(argv):
    x = Xbl()
    cmd = argv[1] if len(argv) > 1 else "parse"
    if cmd == "parse":
        print("entry=%#x segs=%d" % (x.entry, len(x.segs)))
        for k, s in enumerate(x.segs):
            print("  seg%d flags=%d off=%#x va=%#x filesz=%#x memsz=%#x"
                  % (k, s["flags"], s["off"], s["va"], s["filesz"], s["memsz"]))
    elif cmd == "dump":
        x.dump(int(argv[2], 16), int(argv[3]) if len(argv) > 3 else 60)
    elif cmd == "funcs":
        va = int(argv[2], 16)
        start = x.prologue_back(va)
        print("anchor=%#x guess_func_start=%s" % (va, hex(start) if start else None))
        if start:
            end = x.func_end(start)
            print("func_end=%s size=%s" % (hex(end) if end else None,
                                           hex(end - start) if end else None))
            for a, m, t in x.bl_targets(start, end or start + 0x400):
                print("  %#x  %s %#x" % (a, m, t))
        x.dump(start or va, 80)
    elif cmd == "callers":
        tgt = int(argv[2], 16)
        for a in x.callers(tgt):
            print("caller %#x" % a)
    elif cmd == "strings":
        for va, txt in x.strings(argv[2]):
            print(("va=%#x " % va if va else "        ") + txt[:120])
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv)