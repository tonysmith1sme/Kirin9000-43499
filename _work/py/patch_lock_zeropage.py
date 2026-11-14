p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = nl.join([
    "            const uint64_t clean_lock =",
    "                    std::getenv(\"GLK_LOCK_BSS\") != nullptr",
])
assert old in s, "clean_lock block not found"

new = nl.join([
    "            /* GLK_LOCK_ZEROPAGE uses empty_zero_page (image offset 0x3d27000)",
    "             * as the lock window, mirroring the reference flow's 'lock = zero",
    "             * page': it is page aligned, writable, never freed, and its first",
    "             * four fields (wait_lock, waiters.rb_root, rb_leftmost, owner) are",
    "             * zero for free.  Our skb payload page cannot serve this role",
    "             * because it is released when the socket closes, which also means",
    "             * any table planted inside it dangles. */",
    "            const auto image_slid = [](uint64_t image_off) {",
    "                return static_cast<uint64_t>(::ghostlock::profile::init_task()) +",
    "                       (image_off - static_cast<uint64_t>(",
    "                                             ::ghostlock::profile::init_task() -",
    "                                             ::ghostlock::target::address::kImageTextBase));",
    "            };",
    "            const uint64_t clean_lock =",
    "                    std::getenv(\"GLK_LOCK_ZEROPAGE\") != nullptr",
    "                        ? image_slid(0x03d27000ULL)",
    "                    : std::getenv(\"GLK_LOCK_BSS\") != nullptr",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_LOCK_ZEROPAGE added")
