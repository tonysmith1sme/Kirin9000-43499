#!/usr/bin/env python3
"""Build the 5.10-native CVE-2026-98260 write-primitive harness for NOP-AN00."""
import os
import subprocess
import sys

ROOT = r'E:\Kirin9000-43499'
NDK = os.path.join(ROOT, '_work', 'android-ndk-r27c')
CLANG = os.path.join(NDK, 'toolchains', 'llvm', 'prebuilt', 'windows-x86_64',
                     'bin', 'clang.exe')
SRC = os.path.join(ROOT, 'work', 'timer-98260', 'src')
OUT = os.path.join(ROOT, '_work', 'dev', 't98260')


def main():
    cmd = [CLANG, '--target=aarch64-linux-android29', '-O2', '-g0',
           '-Wall', '-Wextra', '-static', '-fPIE',
           '-I', SRC,
           os.path.join(SRC, 'timer98260.c'),
           '-o', OUT, '-pthread']
    print(' '.join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.stdout:
        print(r.stdout)
    if r.stderr:
        print(r.stderr)
    if r.returncode != 0:
        sys.exit(r.returncode)
    print('ok ->', OUT, os.path.getsize(OUT), 'bytes')


if __name__ == '__main__':
    main()
