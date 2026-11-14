p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
lines = open(p, encoding='utf-8', newline='').read().split('\n')

anchor = '                    std::getenv("GLK_TARGET_PAGE_OFF") != nullptr'
idx = next(i for i, l in enumerate(lines) if l == anchor)

block = [
    '                    std::getenv("GLK_TARGET_TASK_CRED") != nullptr',
    '                        ? static_cast<uint64_t>(',
    '                                  session::g_exploit_session.race.owner_task.load()) +',
    '                                  (std::getenv("GLK_TARGET_TASK_CRED")[0] == \'r\'',
    '                                           ? ::ghostlock::kernel::TASK_REAL_CRED_OFF',
    '                                           : ::ghostlock::kernel::TASK_CRED_OFF)',
    anchor,
]
lines[idx:idx + 1] = block
open(p, 'w', encoding='utf-8', newline='').write('\n'.join(lines))
print('cred target selector inserted')
