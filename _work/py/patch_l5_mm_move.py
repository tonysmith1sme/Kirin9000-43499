#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Move the GLK_L5_MM block to *after* the spray: measured on device, the L5
section runs before KernelSnitch's mm leak, so last_mm_struct was still 0."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

start = s.index('            /* mm->owner route:')
end = s.index('            uintptr_t l5_store_target =')
block = s[start:end]
s = s[:start] + s[end:]

ANCHOR = '''                pr_warning("L5: victim did not report uid 0; retiring victim\\n");'''
assert ANCHOR in s
s = s.replace(ANCHOR, block + ANCHOR, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('GLK_L5_MM moved after the spray')
