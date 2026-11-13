"""GLK_OWNER_ZERO: make lock->owner == 0 so the chain takes the
!rt_mutex_owner() branch (line 717..) instead of the owner-boost path."""

p = r'E:\Kirin9000-43499\ghostlock-app\src\core\support\util.cpp'
s = open(p, encoding='utf-8').read()

old = """            put64(p, kernel::LOCK_OFF + 0x18, waiter_task);"""
new = """            /* GLK_OWNER_ZERO drives the !rt_mutex_owner() branch: the chain
             * dequeues (our write), re-enqueues, then wakes the top waiter's
             * task and returns without boosting any owner. */
            put64(p, kernel::LOCK_OFF + 0x18,
                  std::getenv("GLK_OWNER_ZERO") != nullptr ? 0ULL : waiter_task);"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('GLK_OWNER_ZERO added')
