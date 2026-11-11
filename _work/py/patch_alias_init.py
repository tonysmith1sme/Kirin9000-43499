p1 = r'E:\Kirin9000-43499\ghostlock-app\src\core\support\util.cpp'
s = open(p1, encoding='utf-8').read()
old = """        uint64_t waiter_task = ghostlock::profile::slide_init_task();"""
new = """        /* init_task must be reachable: the direct-map alias is what survives
         * KASLR (the text slide does not move the linear map), and the chain
         * dereferences this pointer via get_task_struct(rt_mutex_owner(lock)). */
        uint64_t waiter_task = session::g_exploit_session.addresses.data_alias(
                ghostlock::profile::init_task());"""
assert old in s
s = s.replace(old, new, 1)
open(p1, 'w', encoding='utf-8', newline='\n').write(s)

p2 = r'E:\Kirin9000-43499\ghostlock-app\src\core\route\select_stack_route.cpp'
t = open(p2, encoding='utf-8').read()
old2 = """                {8, (std::getenv("GLK_POISON") != nullptr
                        ? 0xdead0000dead0000ULL
                        : ghostlock::profile::slide_init_task()),
                 "task"},"""
new2 = """                {8, (std::getenv("GLK_POISON") != nullptr
                        ? 0xdead0000dead0000ULL
                        : static_cast<uint64_t>(session::g_exploit_session.addresses.
                              data_alias(ghostlock::profile::init_task()))),
                 "task"},"""
assert old2 in t
t = t.replace(old2, new2, 1)
open(p2, 'w', encoding='utf-8', newline='\n').write(t)
print('init_task via data_alias (slide-proof) for waiter->task and lock->owner')
