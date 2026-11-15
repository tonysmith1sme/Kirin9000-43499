#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Move GLK_L5_MM *before* the child_task cred write: that write is known-useless
(§82.1) and every write risks the +0x1f8 panic, so the MM path must get the
budget first."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

start = s.index('            /* mm->owner route:')
end = s.index('                pr_warning("L5: victim did not report uid 0; retiring victim\\n");')
block = s[start:end]
s = s[:start] + s[end:]

ANCHOR = '            const int32_t cred_ok ='
assert ANCHOR in s
s = s.replace(ANCHOR, block + ANCHOR, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('GLK_L5_MM now runs first')
