p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
lines = open(p, encoding='utf-8', newline='').read().split('\n')

# find the damaged block: the stray "            : ((static_cast" line after the lock entry
for i, l in enumerate(lines):
    if '((static_cast<uint64_t>(kernel::FAKE_WAITER_PRIO) << 32) | 3),' in l and i > 500:
        idx = i
        break
else:
    raise SystemExit('stray line not found')

# rebuild the wake_prio entry properly
lines[idx] = '                {10, clean ? 0ULL'
lines.insert(idx + 1, '                           : ((static_cast<uint64_t>(kernel::FAKE_WAITER_PRIO) << 32) | 3),')
lines.insert(idx + 2, '                 "wake_prio"},')

# the "wake_prio"}, on the following line is now duplicated -> drop it
if lines[idx + 3].strip() == '"wake_prio"},':
    del lines[idx + 3]

open(p, 'w', encoding='utf-8', newline='').write('\n'.join(lines))
print('table repaired')
