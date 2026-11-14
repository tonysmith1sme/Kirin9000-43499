#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bring the L5 per-write attempt budget down to 1: with GLK_SIGKICK the verdict
is truthful, a failure almost always panics (which ends the run anyway), and the
outer round loop already provides the retries -- so extra in-run attempts only
add exposure."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

OLD = '''                /* 2 attempts: with GLK_SIGKICK the route verdict is
                 * truthful, and a miss usually panics -- so spend the
                 * budget across runs, not inside one. */
                const uint32_t l5_attempts = 2;'''
NEW = '''                /* 1 attempt: with GLK_SIGKICK the route verdict is truthful,
                 * a miss almost always panics (ending the run anyway), and the
                 * outer round loop retries -- extra in-run attempts only add
                 * exposure to the +0x1f8 fault. */
                const uint32_t l5_attempts = 1;'''
assert OLD in s
s = s.replace(OLD, NEW, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('l5_attempts = 1')
