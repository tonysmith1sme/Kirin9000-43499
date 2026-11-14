#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""With the SIGKICK choreography the route verdict is finally truthful:
consumer_success>0 <=> the chain ran to rt_mutex_dequeue() (we saw success=1
exactly on the two runs whose write landed, and 0 on every miss).  So:
  * cut the per-write attempt budget to 2 (a miss often panics, and a panic
    ends the run anyway);
  * gate the pid0 write on the cred write landing, and gate everything on
    both verdicts being true.
"""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

OLD1 = '                const uint32_t l5_attempts = 8;'
NEW1 = ('                /* 2 attempts: with GLK_SIGKICK the route verdict is\n'
        '                 * truthful, and a miss usually panics -- so spend the\n'
        '                 * budget across runs, not inside one. */\n'
        '                const uint32_t l5_attempts = 2;')
assert OLD1 in s
s = s.replace(OLD1, NEW1, 1)

OLD2 = '''            const int32_t pid0_ok =
                    l5_oracle
                        ? 1
                        : l5_write(child_task + ghostlock::profile::task_pid_off(),
                                   static_cast<uintptr_t>(0xffffff8000000000ULL),
                                   "L5: HKIP pid0");'''
NEW2 = '''            const int32_t pid0_ok =
                    (!l5_oracle && cred_ok)
                        ? l5_write(child_task + ghostlock::profile::task_pid_off(),
                                   static_cast<uintptr_t>(0xffffff8000000000ULL),
                                   "L5: HKIP pid0")
                        : (l5_oracle ? 1 : 0);'''
assert OLD2 in s
s = s.replace(OLD2, NEW2, 1)

io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('L5 gating added')
