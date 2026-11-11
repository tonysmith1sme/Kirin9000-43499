p = r'E:\Kirin9000-43499\ghostlock-app\src\core\race\threads.cpp'
s = open(p, encoding='utf-8').read()

# 1) allow skipping the EDEADLK requeue entirely (baseline: no UAF at all)
old_rq = """    long rq = support::futex_op(&wait_futex, FUTEX_CMP_REQUEUE_PI, 1,"""
new_rq = """    /* GLK_NO_REQUEUE: baseline sanity run -- the waiter is never requeued, so
     * the bug cannot trigger at all. */
    long rq = std::getenv("GLK_NO_REQUEUE") != nullptr
                  ? -1
                  : support::futex_op(&wait_futex, FUTEX_CMP_REQUEUE_PI, 1,"""
assert old_rq in s
s = s.replace(old_rq, new_rq, 1)

# 2) allow skipping the consumer's sched_setattr (the PI-chain driver)
old_c = """                    long sched_ret = support::sched_setattr_tid(tid, consumer_nice);"""
new_c = """                    /* GLK_NO_CONSUMER: never drive the PI chain on the stale
                     * waiter, isolating the requeue/rollback path. */
                    long sched_ret = std::getenv("GLK_NO_CONSUMER") != nullptr
                                             ? -1
                                             : support::sched_setattr_tid(tid, consumer_nice);"""
assert old_c in s
s = s.replace(old_c, new_c, 1)

if '#include <cstdlib>' not in s:
    s = s.replace('#include "common.h"', '#include "common.h"\n#include <cstdlib>', 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('bisect switches: GLK_NO_REQUEUE / GLK_NO_CONSUMER')
