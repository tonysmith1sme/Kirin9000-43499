p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

anchor = "            const uint64_t child_target ="
assert anchor in s
call = nl.join([
    "            if (std::getenv(\"GLK_CRED_FAKE\") != nullptr) {",
    "                const char *sec = std::getenv(\"GLK_CRED_FAKE\");",
    "                const unsigned long sec_off =",
    "                        (sec != nullptr && *sec != '\\0')",
    "                                ? static_cast<unsigned long>(std::strtoul(sec, nullptr, 16))",
    "                                : 0x68UL;",
    "                support::patch_fake_cred(slide_for_target, sec_off);",
    "            }",
    anchor,
])
s = s.replace(anchor, call, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("route now calls patch_fake_cred")
