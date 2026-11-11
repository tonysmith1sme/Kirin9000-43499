#!/usr/bin/env python3
"""Build the NOP-AN00 preload.so exactly like the project Makefile does,
but with the Windows NDK clang (no make/msys needed)."""
import os
import subprocess
import sys

ROOT = r'E:\Kirin9000-43499\work\nop-an00-exploit'
NDKBIN = r'E:\Kirin9000-43499\_work\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin'
CLANG = os.path.join(NDKBIN, 'clang.exe')
API = 31
PROJECT = 'nop-an00-HOS3.0'
OUT = os.path.join(ROOT, 'build', PROJECT, 'bin')
EMBED = os.path.join(ROOT, 'build', 'embed')
os.makedirs(OUT, exist_ok=True)
os.makedirs(EMBED, exist_ok=True)

target_flags = ['--target=aarch64-linux-android%d' % API]
defs = ['-DTARGET_CONFIG_H="targets/%s/target.h"' % PROJECT]
common = ['-O2', '-g0', '-Wall', '-Wextra', '-Isrc'] + defs

core = ['src/main.c', 'src/util.c', 'src/slide.c', 'src/fops.c', 'src/pipe.c',
        'src/root.c']
preload_srcs = core + ['src/preload.c', 'src/su_blob.S', 'src/wallpaper_blob.S']

su_out = os.path.join(EMBED, 'su_daemon_aarch64_pie')
cmd = [CLANG] + target_flags + ['-fPIE', '-pie'] + common + [
    'src/su_daemon.c', '-o', su_out]
print('CC su_daemon'); r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
print(r.stdout[-3000:]); print(r.stderr[-6000:])
if r.returncode != 0:
    sys.exit(1)

so_out = os.path.join(OUT, 'preload.so')
cmd = [CLANG] + target_flags + ['-fPIC'] + common + [
    '-Wno-unused-parameter', '-Wno-sign-compare', '-Wno-unused-function'] + \
    preload_srcs + ['-shared', '-o', so_out, '-pthread']
print('CC preload.so'); r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
print(r.stdout[-3000:]); print(r.stderr[-9000:])
if r.returncode != 0:
    sys.exit(1)

print('OK ->', so_out, os.path.getsize(so_out), 'bytes')
