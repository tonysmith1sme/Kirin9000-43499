#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Recover task_struct field offsets from the kernel image by disassembling the
functions that touch them.  Usage: task_offsets.py <image_off> <size> [filter]
"""
import re
import subprocess
import sys

ODOMP = r'_work\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-objdump.exe'
ELF = r'_work\dev\kernel_image.elf'
BASE = 0xFFFFFFC010000000

fn = int(sys.argv[1], 16)
size = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x300
want = sys.argv[3].split(',') if len(sys.argv) > 3 else ['add', 'bl', 'str', 'stp', 'ldr']

start = BASE + fn
stop = start + size
r = subprocess.run([ODOMP, '-d', '--triple=aarch64', '--no-show-raw-insn',
                    '--start-address=%#x' % start, '--stop-address=%#x' % stop, ELF],
                   capture_output=True, text=True)
pat = re.compile(r'\s*([0-9a-f]{16}):\s+(.*)$')
for line in r.stdout.splitlines():
    m = pat.match(line)
    if not m:
        continue
    body = m.group(2).strip()
    if any(body.startswith(w) for w in want):
        print('+%#06x' % (int(m.group(1), 16) - start), body)
