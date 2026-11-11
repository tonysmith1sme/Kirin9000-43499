p = r'E:\Kirin9000-43499\ghostlock-app\src\core\support\util.cpp'
s = open(p, encoding='utf-8').read()

old = """            /* owner = 0: rt_mutex_owner() returns NULL, so the PI chain
             * stops right away and never dereferences a fake task. */
            put64(p, kernel::LOCK_OFF + 0x18, 0);"""

new = """            /* owner = INIT_TASK.  rt_mutex_adjust_prio_chain() takes
             * get_task_struct(rt_mutex_owner(lock)) *before* it dequeues the
             * waiter, so owner must be a real task_struct: NULL dereferences,
             * and a page-resident fake task has to satisfy the scheduler.
             * With INIT_TASK the chain walks real memory, reaches
             * rt_mutex_dequeue() (our 8-byte write) and then stops at
             * init_task->pi_blocked_on == NULL. */
            put64(p, kernel::LOCK_OFF + 0x18, waiter_task);"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('lock->owner = INIT_TASK')
