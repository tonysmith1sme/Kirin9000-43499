p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = '            support::dump_payload_windows("page-after");'
assert old in s, "page-after dump call not found"

add = nl.join([
    old,
    "            /* The skb data page is a copy of the userspace buffer, so read the",
    "             * write back through the peer socket instead of that buffer. */",
    "            const uint64_t expect =",
    "                    static_cast<uint64_t>(session::g_exploit_session.heap.current.base) +",
    "                    env_off(\"GLK_PARENT_PAGE_OFF\", 0xF00ULL);",
    "            (void) support::verify_payload_writeback(expect);",
])
s = s.replace(old, add, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("route calls verify_payload_writeback")
