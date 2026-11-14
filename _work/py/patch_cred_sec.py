p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# replace the blanket pointer fill with a single configurable security field
start = s.find("                /* The pointer fields (key rings when CONFIG_KEYS is on, then")
assert start > 0, "pointer-fill comment not found"
end = s.find("                pr_info(\"cred fake pointers -> %#llx\\n\",", start)
assert end > start
end = s.find(nl, s.find("));", end)) + 1

new = nl.join([
    "                /* Only the LSM blob pointer has to be plausible: getuid() reads",
    "                 * uid/euid from the cred itself and never dereferences user,",
    "                 * user_ns or group_info, so those stay zero while `security`",
    "                 * points at a zeroed page area (sid 0, the kernel SID).  Its",
    "                 * offset depends on CONFIG_KEYS, so GLK_CRED_FAKE takes the",
    "                 * candidate offset directly. */",
    "                const char *sec_env = std::getenv(\"GLK_CRED_FAKE\");",
    "                unsigned long sec_off = 0x68;",
    "                if (sec_env != nullptr && *sec_env != '\\0')",
    "                    (void) std::sscanf(sec_env, \"%lx\", &sec_off);",
    "                if (sec_off != 0 && sec_off + 8 <= 0x100) {",
    "                    const uint64_t blob =",
    "                            static_cast<uint64_t>(base) + co + 0x800ULL;",
    "                    put64(p, co + sec_off, blob);",
    "                    pr_info(\"cred fake security @%#lx -> %#llx\\n\", sec_off,",
    "                            static_cast<unsigned long long>(blob));",
    "                }",
])
s = s[:start] + new + s[end:]
open(p, 'w', encoding='utf-8', newline='').write(s)
print("cred security offset made configurable")
