p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "            put64(p, kernel::LEFT_OFF + 0x10, 0);"
assert old in s, "LEFT_OFF tail not found"

new = nl.join([
    old,
    "",
    "            /* GLK_FAKE_TOP crafts a second rt_mutex_waiter inside the page",
    "             * and points the lock's cached leftmost at it.  rt_mutex_top_waiter()",
    "             * then returns the same object before and after the erase, so [9]",
    "             * takes the 'prerequeue == top' shortcut and never calls",
    "             * wake_up_process() - which is unusable here because",
    "             * try_to_wake_up() reads *(task + 0x9d0) and that is zero for every",
    "             * task the harness can name (see the pstore disassembly).",
    "             *   fake node at +0xE20: tree_entry{pc=0, right=0, left=0},",
    "             *   task at +0xE50 = lock_owner, lock at +0xE58 = lock address,",
    "             *   prio at +0xE68 = FAKE_WAITER_PRIO. */",
    "            if (std::getenv(\"GLK_FAKE_TOP\") != nullptr) {",
    "                const uint64_t page = static_cast<uint64_t>(base);",
    "                put64(p, 0xE10, page + 0xE20); /* rb_leftmost */",
    "                put64(p, 0xE20, 0);            /* fake tree pc */",
    "                put64(p, 0xE28, 0);            /* fake tree right */",
    "                put64(p, 0xE30, 0);            /* fake tree left */",
    "                put64(p, 0xE38, 0);            /* fake pi_tree pc */",
    "                put64(p, 0xE40, 0);            /* fake pi_tree right */",
    "                put64(p, 0xE48, 0);            /* fake pi_tree left */",
    "                put64(p, 0xE50, lock_owner);   /* fake task */",
    "                put64(p, 0xE58, page + 0xE00); /* fake lock == our lock */",
    "                put32(p, 0xE68, kernel::FAKE_WAITER_PRIO); /* fake prio */",
    "            }",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_FAKE_TOP added")
