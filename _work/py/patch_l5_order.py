#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Swap the L5 write order (cred first, pid0 second) by index surgery."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

a = s.index('const int32_t pid0_ok =')
b = s.index('const int32_t cred_ok =')
c = s.index('pr_info("L5: route verdict')

pid_seg = s[a:b]
cred_seg = s[b:c]

NOTE = '''            /* Cred first, pid0 second.  The victim reports its uid through a
             * pipe (read + getuid + write) and none of those reaches an
             * hkip_check_*() call, so a landed cred alone already shows up as
             * "uid 0" while the HKIP bit is still 0.  Ordering it first makes
             * the two stores independently informative: the uid report answers
             * "did the cred store land", and whether the victim can then fork
             * answers "did the pid0 store land" (copy_process() calls
             * hkip_check_xid_root() on current, which SIGKILLs a uid-0 task
             * whose pid bit is still 0). */
'''

new = NOTE + cred_seg + '            ' + pid_seg.lstrip()
s = s[:a] + new + s[c:]
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('swapped')
