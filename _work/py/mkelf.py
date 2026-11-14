"""Wrap the raw kernel Image into a minimal AArch64 ELF so llvm-objdump can
disassemble it, then dump the instructions around a given image offset."""
import os
import struct
import subprocess
import sys

IMG = r"BASE整理\boot_unpacked\BOOT\kernel_Image"
BASE = 0xFFFFFFC010000000
OUT = r"_work\dev\kernel_image.elf"
ODOMP = r"_work\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-objdump.exe"


def mkelf():
    data = open(IMG, "rb").read()
    pad = 0x1000
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehsize, phentsize, phnum = 64, 56, 1
    phoff = ehsize
    body = data
    entry = BASE
    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH",
                                 2, 183, 1, entry, phoff, 0, 0,
                                 ehsize, phentsize, phnum, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, pad, BASE, BASE, len(body), len(body), 0x1000)
    with open(OUT, "wb") as f:
        f.write(ehdr + phdr)
        f.write(b"\x00" * (pad - len(ehdr) - len(phdr)))
        f.write(body)
    return len(body)


if __name__ == "__main__":
    if not os.path.exists(ODOMP):
        sys.exit("llvm-objdump not found")
    if not os.path.exists(OUT) or os.path.getmtime(OUT) < os.path.getmtime(IMG):
        print("wrapping image ->", OUT, mkelf(), "bytes")
    fn = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x1A2C60
    delta = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x1F8
    start = BASE + fn + delta - 0x30
    stop = BASE + fn + delta + 0x30
    r = subprocess.run([ODOMP, "-d", "--triple=aarch64", "--no-show-raw-insn",
                        "--start-address=%#x" % start, "--stop-address=%#x" % stop, OUT],
                       capture_output=True, text=True)
    print(r.stdout[-4000:])
    if r.returncode != 0:
        print("rc", r.returncode, r.stderr[-500:])
