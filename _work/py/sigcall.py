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
    if i < 0:
        return "?"
    return "%s+0x%x" % (syms[offs[i]], off - offs[i])


start = base + 0x91FD4
stop = start + 0x9A0
r = subprocess.run([ODOMP, "-d", "--triple=aarch64", "--no-show-raw-insn",
                    "--start-address=%#x" % start, "--stop-address=%#x" % stop,
                    r"_work\dev\kernel_image.elf"], capture_output=True, text=True)
prev = ""
for line in r.stdout.splitlines():
    line = line.strip()
    m = re.match(r"^([0-9a-f]+):\s+(.*)$", line)
    if not m:
        continue
    addr = int(m.group(1), 16)
    ins = m.group(2)
    if ins.startswith("bl\t") or ins.startswith("bl "):
        tgt = ins.split()[-1]
        tgt = tgt.split("<")[0]
        try:
            toff = int(tgt, 16) - base
        except ValueError:
            continue
        print("%08x  %-34s  <- %s" % (addr - base, name_of(toff), prev))
    prev = ins
