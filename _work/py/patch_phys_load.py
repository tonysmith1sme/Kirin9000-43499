#!/usr/bin/env python3
"""Set the image->direct-map delta in the profile generator to the measured 0x80000.

Device evidence (work/cve-2026-43499-revisit.md §59): the kernel image sits
TEXT_OFFSET = 0x80000 above the linear-map base, so kernel_phys_load must be
kernel_phys_offset + 0x80000, not equal to it.
"""
PATH = "_work/py/gen_bin.py"
OLD = '("kernel_phys_load", 0x80000000)'
NEW = '("kernel_phys_load", 0x80008000)'

s = open(PATH, encoding="utf-8").read()
if NEW in s:
    print("already patched")
elif OLD in s:
    open(PATH, "w", encoding="utf-8", newline="").write(s.replace(OLD, NEW))
    print("patched", OLD, "->", NEW)
else:
    raise SystemExit("pattern not found")
