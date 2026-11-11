p = r'E:\Kirin9000-43499\ghostlock-app\src\core\route\select_stack_route.cpp'
s = open(p, encoding='utf-8').read()

old = '                {8, (session::g_exploit_session.heap.current.fake_task), "task"},'
new = ('                /* Temporary liveness probe: GLK_POISON makes waiter->task a\n'
       '                 * wild pointer, so a panic proves the PI walk really runs on\n'
       '                 * the waiter we stamped from the pselect stack. */\n'
       '                {8, (std::getenv("GLK_POISON") != nullptr\n'
       '                        ? 0xdead0000dead0000ULL\n'
       '                        : (session::g_exploit_session.heap.current.fake_task)),\n'
       '                 "task"},')
assert old in s
s = s.replace(old, new, 1)
if '#include <cstdlib>' not in s:
    s = s.replace('#include "common.h"', '#include "common.h"\n#include <cstdlib>', 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('GLK_POISON liveness probe added to the compact task word')
