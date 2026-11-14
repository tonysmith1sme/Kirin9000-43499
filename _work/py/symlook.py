#!/usr/bin/env python3
"""Look up kernel symbols by name or by address neighbourhood.

Usage:
    python _work/py/symlook.py name <sym> [<sym> ...]
    python _work/py/symlook.py near <hexaddr> [<count>]
"""
import json
import sys

BASE = 0x1FFFFFF800000000
PATH = "_work/out/kallsyms.json"


def load():
    raw = json.load(open(PATH, encoding="utf-8"))
    if isinstance(raw, dict) and "syms" in raw:
        table = raw["syms"]
        relbase = raw.get("relative_base") or 0
    else:
        table = raw[0] if isinstance(raw, list) else raw
        relbase = 0
    out = []
    for name, vals in table.items():
        items = [vals] if isinstance(vals, int) else vals
        for v in items:
            if isinstance(v, int):
                out.append((name, v + relbase))
    out.sort(key=lambda kv: kv[1])
    return out


def off(addr):
    return addr - BASE


def main():
    syms = load()
    mode = sys.argv[1]
    if mode == "name":
        want = set(sys.argv[2:])
        for name, addr in syms:
            if name in want:
                print(f"{name} = {addr:#x}  (off {off(addr):#x})")
    elif mode == "near":
        target = int(sys.argv[2], 16)
        count = int(sys.argv[3]) if len(sys.argv) > 3 else 12
        idx = 0
        for i, (name, addr) in enumerate(syms):
            if addr <= target:
                idx = i
            else:
                break
        for name, addr in syms[max(0, idx - count): idx + count]:
            mark = "<<" if addr <= target and name == syms[idx][0] else ""
            print(f"{addr - target:+#010x}  {addr:#x}  (off {off(addr):#x})  {name} {mark}")


if __name__ == "__main__":
    main()
