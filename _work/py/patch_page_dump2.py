p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "            put64(p, kernel::LEFT_OFF + 0x10, 0);"
assert old in s, "LEFT_OFF tail not found"

lines = [
    old,
    "",
    "            /* The payload is the userspace skb buffer, so its bytes are",
    "             * readable here: dump the windows the clean shape depends on",
    "             * (lock +0xE00, R +0xE80, parent +0xF00) to see whether a later",
    "             * step overwrote them. */",
    "            const auto rd = [p](size_t off) {",
    "                uint64_t v = 0;",
    "                __builtin_memcpy(&v, p + off, sizeof v);",
    "                return v;",
    "            };",
    '            pr_info("page e00=%016llx e08=%016llx e10=%016llx e18=%016llx "',
    '                    "e80=%016llx e88=%016llx f00=%016llx f10=%016llx\\n",',
    "                    (unsigned long long) rd(0xE00), (unsigned long long) rd(0xE08),",
    "                    (unsigned long long) rd(0xE10), (unsigned long long) rd(0xE18),",
    "                    (unsigned long long) rd(0xE80), (unsigned long long) rd(0xE88),",
    "                    (unsigned long long) rd(0xF00), (unsigned long long) rd(0xF10));",
]
s = s.replace(old, nl.join(lines), 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("page dump inserted in scope")
