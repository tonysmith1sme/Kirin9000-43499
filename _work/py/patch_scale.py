p = r'E:\Kirin9000-43499\ghostlock-app\src\core\support\util.cpp'
s = open(p, encoding='utf-8').read()

repl = [
 ("prepare_ctx.childs.assign(8 * mm_objs_per_slab, 0);",
  "prepare_ctx.childs.assign(SPRAY_SCALE(8 * mm_objs_per_slab), 0);"),
 ("spray_ctx.childs.assign((1 + kernel::MM_PARTIALS) * mm_objs_per_slab, 0);",
  "spray_ctx.childs.assign(SPRAY_SCALE((1 + kernel::MM_PARTIALS) * mm_objs_per_slab), 0);"),
 ("pre_ctx.childs.assign(mm_objs_per_slab - 1, 0);",
  "pre_ctx.childs.assign(SPRAY_SCALE(mm_objs_per_slab - 1), 0);"),
 ("post_ctx.childs.assign(mm_objs_per_slab, 0);",
  "post_ctx.childs.assign(SPRAY_SCALE(mm_objs_per_slab), 0);"),
]
for old, new in repl:
    assert old in s, old
    s = s.replace(old, new, 1)

anchor = 'namespace ghostlock::support {'
define = '''/* Device-tunable spray scale.  The stock counts fork ~543 processes, which
 * this HarmonyOS build does not survive (async kernel death right after the
 * spray, no oops text).  GHOSTLOCK_SPRAY_SCALE=8 shrinks every pool. */
#ifndef GHOSTLOCK_SPRAY_SCALE
#define GHOSTLOCK_SPRAY_SCALE 1
#endif
#define SPRAY_SCALE(n) (((n) / GHOSTLOCK_SPRAY_SCALE) ? ((n) / GHOSTLOCK_SPRAY_SCALE) : 1)

namespace ghostlock::support {'''
assert anchor in s
s = s.replace(anchor, define, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('spray scale knob added (compile-time GHOSTLOCK_SPRAY_SCALE)')
