p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = nl.join([
    "            put64(p, kernel::LOCK_OFF + 0x18,",
    "                  std::getenv(\"GLK_OWNER_ZERO\") != nullptr",
    "                                  ? 0ULL",
    "                              : std::getenv(\"GLK_OWNER_INIT\") != nullptr",
    "                                  ? static_cast<uint64_t>(0xffffff80036f4980ULL)",
    "                                  : waiter_task);",
])
assert old in s, "owner write block not found"

new = nl.join([
    "            const uint64_t lock_owner =",
    "                    std::getenv(\"GLK_OWNER_ZERO\") != nullptr",
    "                        ? 0ULL",
    "                    : std::getenv(\"GLK_OWNER_INIT\") != nullptr",
    "                        ? static_cast<uint64_t>(0xffffff80036f4980ULL)",
    "                        : waiter_task;",
    "            put64(p, kernel::LOCK_OFF + 0x18, lock_owner);",
    "            /* The clean shapes put lock at payload_base + 0xE00 (the page's",
    "             * first 0x20 bytes are occupied), so its owner field lives at",
    "             * +0xE18.  Writing it in both places keeps every window choice",
    "             * consistent. */",
    "            put64(p, 0xE18, lock_owner);",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("owner written at the tail window too")
