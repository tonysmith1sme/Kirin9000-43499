p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
lines = open(p, encoding='utf-8', newline='').read().split('\n')

start = next(i for i, l in enumerate(lines)
             if 'TASK_REAL_CRED_OFF' in l and '?' in l)
# include the guard line above and the closing paren line below
guard = start - 1
end = start
while ')' not in lines[end] or lines[end].strip().startswith('?'):
    end += 1

block = [
    '                                  /* Offsets derived from this image: init_task holds',
    '                                   * pointers to init_cred at +0x7f8 (real_cred) and',
    '                                   * +0x800 (cred), not the profile defaults. */',
    "                                  (std::getenv(\"GLK_TARGET_TASK_CRED\")[0] == 'r'",
    '                                           ? 0x7f8ULL',
    '                                           : 0x800ULL),',
]
lines[guard:end + 1] = block
open(p, 'w', encoding='utf-8', newline='').write('\n'.join(lines))
print('cred offsets corrected')
