p = r'E:\Kirin9000-43499\work\nop-an00-exploit\src\slide.c'
s = open(p, encoding='utf-8').read()

old = """    {WAITER_TASK_OFF, SLIDE_INIT_TASK, "task"},"""
new = """    {WAITER_TASK_OFF,
     getenv("GHOSTLOCK_CANARY") ? 0xdead000000000000ULL : SLIDE_INIT_TASK,
     "task"},"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('slide.c canary mode added')
