p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = nl.join([
    "                {9, arm_child",
    "                          ? static_cast<uint64_t>(",
    "                                    session::g_exploit_session.heap.current.fake_lock)",
    "                          : (clean ? clean_lock_final",
    "                                   : (session::g_exploit_session.heap.current.fake_lock)),",
    "                 \"lock\"},",
])
assert old in s, "lock entry missing"

new = nl.join([
    "                /* arm_child normally keeps the lock inside our payload page;",
    "                 * GLK_LOCK_ZERO swaps in the all-zero .bss window that the",
    "                 * root-write shape already validated, which isolates whether a",
    "                 * failure comes from the arm or from the payload-page lock. */",
    "                {9, (arm_child && std::getenv(\"GLK_LOCK_ZERO\") == nullptr)",
    "                          ? static_cast<uint64_t>(",
    "                                    session::g_exploit_session.heap.current.fake_lock)",
    "                          : (clean ? clean_lock_final",
    "                                   : (session::g_exploit_session.heap.current.fake_lock)),",
    "                 \"lock\"},",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("arm_child lock selectable")
