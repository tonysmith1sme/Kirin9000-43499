p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = ("            const uint64_t child_target =" + nl
       + "                    clean_alias(env_off(\"GLK_TARGET_OFF\", 0x03b97708ULL));")
assert old in s, "child_target anchor missing"

new = nl.join([
    "            /* GLK_TARGET_RAW bypasses the image-alias translation so a",
    "             * non-mapped address can be used as a positive control: if the",
    "             * !child store really executes, writing pc into *T faults. */",
    "            const uint64_t child_target =",
    "                    std::getenv(\"GLK_TARGET_RAW\") != nullptr",
    "                        ? env_off(\"GLK_TARGET_RAW\", 0xdead000000002000ULL)",
    "                        : clean_alias(env_off(\"GLK_TARGET_OFF\", 0x03b97708ULL));",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_TARGET_RAW added")
