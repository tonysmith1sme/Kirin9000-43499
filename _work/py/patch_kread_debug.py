#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Instrument kread32: print poolsize before the plant, the route verdict, and
poolsize after -- enough to tell "write did not take effect" from "read too
early" or "wrong data slot"."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

OLD = '''                if (!planted) {
                    pr_warning("kread: data slot write failed for 0x%016zx\\n",
                               static_cast<size_t>(addr));
                    return 0xffffffffU;
                }'''
NEW = '''                const auto read_pool = [&](void) -> int32_t {
                    char b[32] = {0};
                    const int f = open("/proc/sys/kernel/random/poolsize",
                                       O_RDONLY | O_CLOEXEC);
                    if (f < 0) return -1;
                    const ssize_t g = read(f, b, sizeof(b) - 1);
                    close(f);
                    return (g > 0) ? static_cast<int32_t>(strtol(b, nullptr, 10)) : -1;
                };
                if (!planted) {
                    pr_warning("kread: data slot write FAILED addr=0x%016zx pool=%d\\n",
                               static_cast<size_t>(addr), read_pool());
                    return 0xffffffffU;
                }
                pr_info("kread: planted addr=0x%016zx -> pool=%d\\n",
                        static_cast<size_t>(addr), read_pool());'''
assert OLD in s
s = s.replace(OLD, NEW, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('kread32 instrumented')
