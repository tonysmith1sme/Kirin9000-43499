"""Dump a wide window of the kernel Image with llvm-objdump and mark offsets."""
import re
import subprocess
import sys

ELF = r"_work\dev\kernel_image.elf"
BASE = 0xFFFFFFC010000000
ODOMP = r"_work\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-objdump.exe"


def dump(fn, start_off, size, marks=()):
    start = BASE + fn + start_off
    stop = start + size
    r = subprocess.run([ODOMP, "-d", "--triple=aarch64", "--no-show-raw-insn",
                        "--start-address=%#x" % start, "--stop-address=%#x" % stop, ELF],
                       capture_output=True, text=True)
    for line in r.stdout.splitlines():
        m = re.match(r"\s*([0-9a-f]{16}):\s+(.*)$", line)
        if not m:
            continue
        addr = int(m.group(1), 16) - BASE - fn
        body = m.group(2).strip()
        flag = ""
        for mk in marks:
            if addr == mk:
                flag = "   <== MARK +%#x" % mk
        if body.startswith("bl"):
            flag += "   [CALL]"
        print("+%#06x  %s%s" % (addr, body, flag))


if __name__ == "__main__":
    fn = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x1A2C60
    start = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x0
    size = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x300
    marks = [int(x, 16) for x in sys.argv[4:]]
    dump(fn, start, size, marks)
