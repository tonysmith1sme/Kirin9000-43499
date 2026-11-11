p = r'E:\Kirin9000-43499\ghostlock-app\src\core\route\select_stack_route.cpp'
s = open(p, encoding='utf-8').read()
old = 'const int32_t attempts = layout.compact_waiter.value_or(0) ? 4 : 1;'
new = ('/* One attempt per stage: every attempt re-runs the full KernelSnitch spray,\n'
       ' * and on this device the accumulated spray state kills the kernel before\n'
       ' * the retry ladder is useful. */\n'
       '        const int32_t attempts = 1;')
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('select route attempts -> 1')
