p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
lines = open(p, encoding='utf-8', newline='').read().split('\n')

# 1) fix the ternary: the new branch must start with ':'
for i, l in enumerate(lines):
    if l.strip() == 'std::getenv("GLK_TARGET_TASK_CRED") != nullptr':
        lines[i] = l.replace('std::getenv("GLK_TARGET_TASK_CRED")',
                             ': std::getenv("GLK_TARGET_TASK_CRED")', 1)
        break

# 2) drop the unused candidate table (superseded by the symbol table vote)
start = next(i for i, l in enumerate(lines) if 'constexpr fn_range kCandidates[] = {' in l)
# include the struct line just above
if 'struct fn_range' in lines[start - 1]:
    start -= 1
end = start
while not lines[end].rstrip().endswith('};'):
    end += 1
# also drop the comment line above the struct
if lines[start - 1].strip().startswith('/* start,size pairs'):
    start -= 1
del lines[start:end + 1]

# 3) fix the tautological comparison warning
for i, l in enumerate(lines):
    if 'ev->size > kDataSize' in l:
        lines[i] = l.replace(' || ev->size > kDataSize', '')
        break

open(p, 'w', encoding='utf-8', newline='').write('\n'.join(lines))
print('ternary fixed, dead table removed, warning fixed')
