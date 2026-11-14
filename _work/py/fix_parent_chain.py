p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
lines = open(p, encoding='utf-8', newline='').read().split('\n')

# the GLK_PARENT_IMAGE branch lost its leading ':'; restore it
for i, l in enumerate(lines):
    if l.strip() == 'std::getenv("GLK_PARENT_PAGE_OFF") != nullptr' and lines[i - 1].strip() == '':
        lines[i] = l.replace('std::getenv("GLK_PARENT_PAGE_OFF")',
                             ': std::getenv("GLK_PARENT_PAGE_OFF")', 1)
        # drop the stray blank line the insert left
        del lines[i - 1]
        break

open(p, 'w', encoding='utf-8', newline='').write('\n'.join(lines))
print('parent chain fixed')
