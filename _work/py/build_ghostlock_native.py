#!/usr/bin/env python3
"""Build ghostlock-app's native binary (README 'CLI tools' path) on Windows.

Mirrors src/Makefile: same sources, flags, API level and NDK toolchain, but
driven from Python because there is no `make` in the NDK anymore.
"""
import os
import subprocess
import sys

REPO = r'E:\Kirin9000-43499\ghostlock-app'
SRC = os.path.join(REPO, 'src')
NDK = r'E:\Kirin9000-43499\_work\android-ndk-r27c'
API = 35
TOOLBIN = os.path.join(NDK, r'toolchains\llvm\prebuilt\windows-x86_64\bin')
CXX = os.path.join(TOOLBIN, 'aarch64-linux-android%d-clang++.cmd' % API)

CXX_SRCS = """core/main.cpp
core/attack/ops.cpp
core/profile/entry.cpp
core/memory/address_space.cpp
core/memory/heap_context.cpp
core/race/pi_race.cpp
core/route/route_controller.cpp
core/route/route_middleware.cpp
core/race/threads.cpp
core/route/tcp_zerocopy_route.cpp
core/route/select_stack_route.cpp
core/support/sigreturn_stamp.cpp
core/route/multicast_waiter_route.cpp
core/memory/payload_builder.cpp
core/session/runtime_config.cpp
core/profile/binary.cpp
core/support/util.cpp
core/session/exploit_session.cpp
core/session/root_child_frontend.cpp
core/session/backend/cve_2026_43499_backend.cpp
core/session/handoff_probe.cpp
core/session/victim_process.cpp
core/session/victim_context.cpp
core/support/native_resource.cpp
core/support/run_state.cpp""".split()

BUILD = os.path.join(REPO, 'build', 'native')
os.makedirs(BUILD, exist_ok=True)

COMMON = ['-O2', '-flto', '-Wall', '-Wextra', '-Wconversion', '-Wsign-conversion',
          '-Wno-unused-parameter', '-Wno-sign-compare', '-Wno-unused-function',
          '-Icore', '-DTARGET_CONFIG_H="kernel/target.h"',
          '-DGHOSTLOCK_SPRAY_SCALE=8']
CXXFLAGS = COMMON + ['-std=c++23', '-fno-rtti']
LDFLAGS = ['-fPIE', '-pie', '-pthread', '-flto', '-static-libstdc++']


def run(cmd):
    r = subprocess.run(cmd, cwd=SRC, capture_output=True, text=True, shell=False)
    return r


def main():
    objs = []
    failed = 0
    for rel in CXX_SRCS:
        obj = os.path.join(BUILD, rel.replace('/', os.sep) + '.o')
        os.makedirs(os.path.dirname(obj), exist_ok=True)
        r = run(['cmd', '/c', CXX] + CXXFLAGS + ['-c', rel, '-o', obj])
        if r.returncode != 0:
            print('FAILED %s' % rel)
            print((r.stdout or '')[-2000:])
            print((r.stderr or '')[-4000:])
            failed += 1
            if failed > 3:
                sys.exit(1)
            continue
        objs.append(obj)
    if failed:
        sys.exit(1)
    out = os.path.join(BUILD, 'ghostlock')
    r = run(['cmd', '/c', CXX] + objs + LDFLAGS + ['-o', out])
    if r.returncode != 0:
        print('LINK FAILED')
        print((r.stdout or '')[-3000:])
        print((r.stderr or '')[-4000:])
        sys.exit(1)
    print('OK ->', out, os.path.getsize(out), 'bytes')


main()
