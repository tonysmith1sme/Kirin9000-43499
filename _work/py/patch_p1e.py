"""Finish P1: decl in decls.hpp, include attack/ops.hpp in util.cpp."""

p = r'E:\Kirin9000-43499\ghostlock-app\src\core\support\decls.hpp'
s = open(p, encoding='utf-8').read()
if 'start_owner_witness' not in s:
    s = s.replace('uintptr_t prepare_kernel_page(const ghostlock::memory::WriteRequest *request);',
                  '/* P1: witness thread that owns a PI futex and leaks its own task. */\n'
                  'int32_t start_owner_witness(void);\n'
                  'uintptr_t prepare_kernel_page(const ghostlock::memory::WriteRequest *request);', 1)
    open(p, 'w', encoding='utf-8', newline='\n').write(s)

p2 = r'E:\Kirin9000-43499\ghostlock-app\src\core\support\util.cpp'
u = open(p2, encoding='utf-8').read()
if 'attack/ops.hpp' not in u:
    u = u.replace('#include "common.h"', '#include "common.h"\n#include "attack/ops.hpp"', 1)
    open(p2, 'w', encoding='utf-8', newline='\n').write(u)
print('decls + include fixed')
