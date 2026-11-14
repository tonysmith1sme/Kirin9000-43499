p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = nl.join([
    "            const uintptr_t cand = seen[i] - (::ghostlock::target::address::kImageTextBase +",
    "                                              kCandidates[c]);",
])
assert old in s, "cand computation not found"
new = nl.join([
    "            /* A sampled IP sits somewhere inside the function, so round the",
    "             * derived slide down to the KASLR granularity (2 MiB) before",
    "             * voting; otherwise every sample votes for a slightly different",
    "             * handful of values. */",
    "            const uintptr_t cand =",
    "                    (seen[i] - (::ghostlock::target::address::kImageTextBase + kCandidates[c])) &",
    "                    ~0x1FFFFFULL;",
])
s = s.replace(old, new, 1)

old2 = nl.join([
    "                if (seen[j] - (::ghostlock::target::address::kImageTextBase + kCandidates[c]) ==",
    "                    cand)",
])
assert old2 in s, "vote comparison not found"
new2 = nl.join([
    "                if (((seen[j] -",
    "                      (::ghostlock::target::address::kImageTextBase + kCandidates[c])) &",
    "                     ~0x1FFFFFULL) == cand)",
])
s = s.replace(old2, new2, 1)

open(p, 'w', encoding='utf-8', newline='').write(s)
print("slide rounded to 2 MiB before voting")
