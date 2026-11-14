p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

anchor = nl.join([
    "            struct pselect_waiter_word words[] = {",
])
assert anchor in s

log = nl.join([
    "            if (arm_child) {",
    "                pr_info(\"arm_child pc=%016llx target=%016llx lock=%016llx \"",
    "                        \"prio=%d base=%016llx\\n\",",
    "                        (unsigned long long) child_parent,",
    "                        (unsigned long long) child_target,",
    "                        (unsigned long long) (std::getenv(\"GLK_LOCK_ZERO\") != nullptr",
    "                                                  ? clean_lock_final",
    "                                                  : static_cast<uint64_t>(",
    "                                                            session::g_exploit_session.heap.current.fake_lock)),",
    "                        139,",
    "                        (unsigned long long) session::g_exploit_session.heap.current.base);",
    "            }",
    anchor,
])
s = s.replace(anchor, log, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("arm_child diagnostic logging added")
