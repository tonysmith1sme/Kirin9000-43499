p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

start = s.find("    uintptr_t best = 0;")
assert start > 0
end = s.find("    pr_info(\"kaslr ring:", start)
assert end > start

vote = nl.join([
    "    uintptr_t best = 0;",
    "    int32_t best_votes = 0;",
    "    /* No upper bound on the slide: this device KASLRs text by over 100 GiB (a",
    "     * pstore oops gave 0x1e52480000), so the only test is alignment.  For each",
    "     * sample IP and candidate range, floor (ip - base - off) to 2 MiB and keep",
    "     * the aligned values that still put the IP inside the range. */",
    "    constexpr uintptr_t kAlign = 0x200000ULL;",
    "    for (size_t c = 0; c < std::size(kCandidates); c++) {",
    "        for (size_t i = 0; i < nseen; i++) {",
    "            const uintptr_t delta = seen[i] - ::ghostlock::target::address::kImageTextBase;",
    "            const uintptr_t upper = delta - kCandidates[c].off;",
    "            for (int32_t back = 0; back < 2; back++) {",
    "                const uintptr_t cand = (upper & ~(kAlign - 1)) - static_cast<uintptr_t>(back) * kAlign;",
    "                if (cand > delta) continue;",
    "                if (delta - cand >= kCandidates[c].off + kCandidates[c].size) continue;",
    "                int32_t votes = 0;",
    "                for (size_t j = 0; j < nseen; j++) {",
    "                    const uintptr_t d2 =",
    "                            seen[j] - ::ghostlock::target::address::kImageTextBase;",
    "                    if (d2 < cand) continue;",
    "                    const uintptr_t o2 = d2 - cand;",
    "                    if (o2 >= kCandidates[c].off && o2 < kCandidates[c].off + kCandidates[c].size)",
    "                        votes++;",
    "                }",
    "                if (votes > best_votes) {",
    "                    best_votes = votes;",
    "                    best = cand;",
    "                }",
    "            }",
    "        }",
    "    }",
    "",
])
s = s[:start] + vote + s[end:]
open(p, 'w', encoding='utf-8', newline='').write(s)
print("alignment-only voting installed")
