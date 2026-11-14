p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# 1) fix the GLK_TARGET_IMAGE expression: base + slide + off
old_start = s.find("                    : std::getenv(\"GLK_TARGET_IMAGE\") != nullptr")
assert old_start > 0
old_end = s.find("                    : clean_alias(env_off(\"GLK_TARGET_OFF\"", old_start)
assert old_end > old_start
new_block = nl.join([
    "                    : std::getenv(\"GLK_TARGET_IMAGE\") != nullptr",
    "                        ? static_cast<uint64_t>(",
    "                                  ::ghostlock::target::address::kImageTextBase) +",
    "                                  static_cast<uint64_t>(slide_for_target) +",
    "                                  env_off(\"GLK_TARGET_OFF\", 0x03b97708ULL)",
])
s = s[:old_start] + new_block + nl + s[old_end:]

# 2) diagnostics inside the probe
old = "    if (best_votes < 1) return 0;"
assert old in s
new = nl.join([
    "    pr_info(\"kaslr probe samples=%zu votes=%d best=%#zx\\n\", nseen, best_votes, best);",
    "    if (best_votes < 1) return 0;",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("target expression fixed + probe diagnostics")
