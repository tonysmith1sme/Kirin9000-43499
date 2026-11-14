p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# 1) use a local parse at the verification site
old = '                    env_off("GLK_PARENT_PAGE_OFF", 0xF00ULL);'
assert old in s
new = nl.join([
    '                    (std::getenv("GLK_PARENT_PAGE_OFF") != nullptr',
    '                             ? static_cast<uint64_t>(std::strtoull(',
    '                                       std::getenv("GLK_PARENT_PAGE_OFF"), nullptr, 16))',
    '                             : 0xF00ULL);',
])
s = s.replace(old, new, 1)

# 2) drop the now-unused image_slid lambda
start = s.find("            const auto image_slid = [](uint64_t image_off) {")
if start > 0:
    end = s.find("            };", start)
    assert end > start
    end = s.find(nl, end) + 1
    s = s[:start] + s[end:]

open(p, 'w', encoding='utf-8', newline='').write(s)
print("verification site fixed, unused lambda removed")
