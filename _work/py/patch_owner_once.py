p = r"ghostlock-app\src\core\race\threads.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "        race->owner_task.store(self_task);"
assert old in s, "owner_task store not found"
new = nl.join([
    "        /* Only the first leak wins: otherwise a later perf_find_task() from",
    "         * another thread overwrites the witness's task and the cred write lands",
    "         * on a task nobody observes. */",
    "        uintptr_t expected = 0;",
    "        (void) race->owner_task.compare_exchange_strong(expected, self_task);",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("owner_task now write-once")
