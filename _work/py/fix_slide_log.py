p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
lines = open(p, encoding='utf-8', newline='').read().split('\n')

# find the broken pr_info and repair it into a single-line string
for i, l in enumerate(lines):
    if 'kaslr slide=' in l and l.rstrip().endswith('target=%#zx'):
        lines[i] = ('                pr_info("kaslr slide=%#zx -> target=%#zx\\n", slide_for_target,')
        # the following line starts with ", slide_for_target," -> drop it
        if i + 1 < len(lines) and lines[i + 1].lstrip().startswith('", slide_for_target'):
            del lines[i + 1]
        break
else:
    raise SystemExit('broken pr_info not found')

open(p, 'w', encoding='utf-8', newline='').write('\n'.join(lines))
print('repaired')
