p = r'E:\Kirin9000-43499\ghostlock-app\src\core\route\select_stack_route.cpp'
s = open(p, encoding='utf-8').read()

old = '                {11, 0, "deadline"},'
new = ('                /* 5.10: word 11 lands on rt_mutex_waiter.prio (0x48).  Keep it\n'
       '                 * equal to the fake task priority so the PI chain needs no\n'
       '                 * rt_mutex_setprio() on our uninitialised fake task. */\n'
       '                {11, static_cast<uint64_t>(kernel::FAKE_TASK_PRIO), "deadline/prio"},')
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('waiter->prio pinned to FAKE_TASK_PRIO (120)')
