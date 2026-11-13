"""GLK_PRIO0: stamp waiter->prio = 0 so rt_mutex_waiter_equal() matches the
synthetic task waiter and the chain bails at line 586 before touching lock."""

p = r'E:\Kirin9000-43499\ghostlock-app\src\core\route\select_stack_route.cpp'
s = open(p, encoding='utf-8').read()

old = '                {11, static_cast<uint64_t>(kernel::FAKE_TASK_PRIO), "deadline/prio"},'
new = ('                {11, std::getenv("GLK_PRIO0") != nullptr\n'
       '                        ? 0ULL\n'
       '                        : static_cast<uint64_t>(kernel::FAKE_TASK_PRIO),\n'
       '                 "deadline/prio"},')
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('GLK_PRIO0 added (waiter->prio = 0)')
