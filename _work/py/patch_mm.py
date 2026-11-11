import re

p = r'E:\Kirin9000-43499\work\nop-an00-exploit\src\common.h'
s = open(p, encoding='utf-8').read()
for name in ('MM_STRUCT_SZ', 'MM_ORDER'):
    pat = re.compile(r'(?m)^#define ' + name + r'\b[^\n]*\n')
    m = pat.search(s)
    if m and ('#ifndef ' + name) not in s:
        s = s[:m.start()] + '#ifndef ' + name + '\n' + m.group(0) + '#endif\n' + s[m.end():]
open(p, 'w', encoding='utf-8', newline='\n').write(s)

p = r'E:\Kirin9000-43499\work\nop-an00-exploit\src\targets\nop-an00-HOS3.0\target.h'
t = open(p, encoding='utf-8').read()
add = """
/* sizeof(struct mm_struct) == 0x3a0: init_mm is followed by memblock at
 * init_mm+0x3a0 in the Image.  Slab order for mm_cachep is 3 (SLUB picks the
 * smallest order holding 4*(fls(nr_cpus)+1) = 20 objects: 32768/928 = 35). */
#define MM_STRUCT_SZ 0x3a0
#define MM_ORDER 3
"""
if 'sizeof(struct mm_struct) == 0x3a0' not in t:
    t = t.replace('#define MM_OWNER_OFF 0', add + '\n#define MM_OWNER_OFF 0')
open(p, 'w', encoding='utf-8', newline='\n').write(t)
print('patched MM_STRUCT_SZ')
