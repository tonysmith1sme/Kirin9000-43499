import bisect
import json
import re
import subprocess

ODOMP = r"_work\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-objdump.exe"
ks = json.load(open(r"_work\out\kallsyms.json"))
base = ks['relative_base']
syms = {v[0] - base: n for n, v in ks['syms'].items()}
offs = sorted(syms)


def name_of(off):
    i = bisect.bisect_right(offs, off) - 1
    return "?" if i < 0 else "%s+0x%x" % (syms[offs[i]], off - offs[i])


start = base + 0x91FD4
r = subprocess.run([ODOMP, "-d", "--triple=aarch64", "--no-show-raw-insn",
                    "--start-address=%#x" % start, "--stop-address=%#x" % (start + 0x9A0),
                    r"_work\dev\kernel_image.elf"], capture_output=True, text=True)
prev = ""
pat = re.compile(r"^([0-9a-f]{8,16}):\s+(\S+)\s*(.*)$")
shown = 0
for line in r.stdout.splitlines():
    m = pat.match(line.strip())
    if not m:
        continue
    addr = int(m.group(1), 16)
    op, ops = m.group(2), m.group(3)
    if op.startswith("bl") and not op.startswith("blr"):
        tgt = ops.split()[0].rstrip("<").strip()
        try:
            toff = int(tgt, 16) - base
        except ValueError:
            prev = op + " " + ops
            continue
        print("%08x  %-40s  after: %s" % (addr - base, name_of(toff), prev))
        shown += 1
        if shown >= 30:
            break
    prev = (op + " " + ops)[:46]
