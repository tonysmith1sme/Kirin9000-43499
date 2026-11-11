#!/usr/bin/env python3
"""Disassemble a symbol from the raw arm64 Image, with pointer/imm annotations."""
import json
import re
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG

TEXT = 0xffffffc010000000
IMG = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image'
data = open(IMG, 'rb').read()
syms = json.load(open(r'E:\Kirin9000-43499\_work\out\kallsyms.json'))['syms']

# symbol -> address map for annotation (unique addresses only)
addr2name = {}
for n, vs in syms.items():
    for v in vs:
        addr2name.setdefault(v, n)

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True


def sym_addr(name, idx=0):
    return syms[name][idx]


def annot(insn):
    notes = []
    for op in insn.operands:
        if op.type == ARM64_OP_IMM:
            v = op.imm & 0xffffffffffffffff
            if v in addr2name:
                notes.append('%s' % addr2name[v])
    return ('  ; ' + ' '.join(notes)) if notes else ''


def disas(name, count=60, idx=0):
    a = sym_addr(name, idx)
    code = data[a - TEXT:a - TEXT + count * 4]
    print('=== %s @0x%x (+0x%x)' % (name, a, a - TEXT))
    for i in md.disasm(code, a):
        print('  %08x  %-8s %s%s' % (i.address, i.mnemonic, i.op_str, annot(i)))


if __name__ == '__main__':
    name = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 60
    disas(name, n)
