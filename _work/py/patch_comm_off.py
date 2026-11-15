#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Our task_comm_off (0x830) is wrong for this build: __set_task_comm does
`add x22, x19, #0x810` before strscpy_pad, while __arm64_sys_getuid confirms
task->cred at 0x800.  Allow GLK_COMM_OFF to override the offset so the check can
be re-run without a profile rebuild."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

OLD = '''                (void) l5_write(child_task + ghostlock::profile::task_comm_off(),
                                static_cast<uintptr_t>(0xffffff8001234567ULL),
                                "L5: comm check");'''
NEW = '''                uintptr_t comm_off = ghostlock::profile::task_comm_off();
                if (const char *co = std::getenv("GLK_COMM_OFF")) {
                    comm_off = static_cast<uintptr_t>(strtoull(co, nullptr, 16));
                }
                pr_info("L5 check: comm_off=0x%zx (built-in 0x%zx)\\n", comm_off,
                        static_cast<size_t>(ghostlock::profile::task_comm_off()));
                (void) l5_write(child_task + comm_off,
                                static_cast<uintptr_t>(0xffffff8001234567ULL),
                                "L5: comm check");'''
assert OLD in s
s = s.replace(OLD, NEW, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('GLK_COMM_OFF added')
