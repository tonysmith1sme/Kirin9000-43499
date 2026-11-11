p = r'E:\Kirin9000-43499\ghostlock-app\src\core\route\select_stack_route.cpp'
s = open(p, encoding='utf-8').read()

old = """                {9, (session::g_exploit_session.heap.current.fake_lock), "lock"},"""
new = """                /* L3 of the staged plan: lock = empty_zero_page.  The chain
                 * reads lock->owner (0) and bails out before it ever
                 * dereferences a page-resident fake task; rt_mutex_dequeue()
                 * still erases our stamped node, so the 8-byte write happens
                 * with no fake object in the path. */
                {9, static_cast<uint64_t>(session::g_exploit_session.addresses.
                              data_alias(ghostlock::profile::empty_zero_page())),
                 "lock"},"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('stamped waiter -> lock = empty_zero_page')
