#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kread32 must not trust a silent miss: poolsize's default is 4096, so a failed
landing looks exactly like a real read of 4096.  Check l5_write's verdict and
retry once; return 0xffffffff on failure so callers can bail."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

OLD = '''            const auto kread32 = [&](uintptr_t addr) -> uint32_t {
                (void) l5_write(pool_data_slot, addr, "kread: data slot");'''
NEW = '''            const auto kread32 = [&](uintptr_t addr) -> uint32_t {
                /* A missed landing leaves poolsize at its 4096 default, which is
                 * indistinguishable from a real read of 4096 -- so gate on the
                 * route verdict and retry once before giving up. */
                bool planted = false;
                for (int tries = 0; tries < 2 && !planted; tries++)
                    planted = l5_write(pool_data_slot, addr, "kread: data slot");
                if (!planted) {
                    pr_warning("kread: data slot write failed for 0x%016zx\\n",
                               static_cast<size_t>(addr));
                    return 0xffffffffU;
                }'''
assert OLD in s
s = s.replace(OLD, NEW, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('kread32 now gates on the verdict')
