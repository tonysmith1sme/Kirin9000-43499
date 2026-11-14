p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = nl.join([
    "                                  static_cast<uint64_t>(slide_for_target) +",
    "                                  env_off(\"GLK_TARGET_OFF\", 0x03b97708ULL)",
])
assert old in s, "target expression not found"
new = nl.join([
    "                                  static_cast<uint64_t>(slide_for_target) +",
    "                                  env_off(\"GLK_SLIDE_ADJ\", 0ULL) +",
    "                                  env_off(\"GLK_TARGET_OFF\", 0x03b97708ULL)",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_SLIDE_ADJ added")
