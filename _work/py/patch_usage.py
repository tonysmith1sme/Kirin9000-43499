p = r'E:\Kirin9000-43499\ghostlock-app\src\core\kernel\target.h'
s = open(p, encoding='utf-8').read()
old = 'inline constexpr int32_t FAKE_TASK_USAGE_OFF = 0x40;'
new = ('/* 5.10: refcount_t usage sits right after task->stack (0x20), proven by\n'
       ' * __put_task_struct(): add x8, x19, #0x28; ldar w8, [x8]. */\n'
       '    inline constexpr int32_t FAKE_TASK_USAGE_OFF = 0x28;')
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('FAKE_TASK_USAGE_OFF -> 0x28')
