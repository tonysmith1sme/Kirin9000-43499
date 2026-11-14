p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "            const uint64_t child_parent ="
assert old in s, "child_parent not found"
add = nl.join([
    "            /* GLK_PARENT_IMAGE names the value written (pc) by image offset:",
    "             * with INIT_CRED this is the classic 'task->cred = &init_cred',",
    "             * which needs no fake cred at all - init_cred already has uid 0,",
    "             * full caps and a valid LSM blob, and we only *point* at it. */",
    "            const uint64_t child_parent =",
    "                    std::getenv(\"GLK_PARENT_IMAGE\") != nullptr",
    "                        ? static_cast<uint64_t>(",
    "                                  ::ghostlock::target::address::kImageTextBase) +",
    "                                  static_cast<uint64_t>(slide_for_target) +",
    "                                  env_off(\"GLK_PARENT_IMAGE\", 0x037048d0ULL)",
    "                    : PLACEHOLDER_PARENT",
])
s = s.replace(old, add, 1)
s = s.replace("                    : PLACEHOLDER_PARENT" + nl, nl, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_PARENT_IMAGE added")
