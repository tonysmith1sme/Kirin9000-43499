#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GLK_TASK_ID: read the first 8 bytes of perf's child_task->comm and print them,
so we can see which task the leak actually points at."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

ANCHOR = '            const int32_t cred_ok ='
assert ANCHOR in s

BLOCK = '''            /* Identify perf's leak: read child_task->comm (two 4-byte reads). */
            if (std::getenv("GLK_TASK_ID") != nullptr) {
                const uintptr_t co = ghostlock::profile::task_comm_off();
                const uint32_t w0 = kread32(child_task + co);
                const uint32_t w1 = kread32(child_task + co + 4);
                char txt[9] = {0};
                for (int b = 0; b < 4; b++) {
                    txt[b] = static_cast<char>((w0 >> (8 * b)) & 0xff);
                    txt[b + 4] = static_cast<char>((w1 >> (8 * b)) & 0xff);
                }
                pr_info("L5 id: child_task=0x%016zx comm=[%s] (%08x %08x)\\n",
                        static_cast<size_t>(child_task), txt, w0, w1);
            }

'''
s = s.replace(ANCHOR, BLOCK + ANCHOR, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('GLK_TASK_ID added')
