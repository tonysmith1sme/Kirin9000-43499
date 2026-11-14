p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

start = s.find("    constexpr uintptr_t kCandidates[] = {")
assert start > 0
end = s.find("};", start)
end = s.find(nl, end) + 1

new = nl.join([
    "    /* start,size pairs of the functions that run during a tight getpid loop. */",
    "    struct fn_range { uintptr_t off; uintptr_t size; };",
    "    constexpr fn_range kCandidates[] = {",
    "        { 0x2477a58ULL, 0x20ULL },   /* el0_svc */",
    "        { 0x247797cULL, 0xdcULL },   /* el0_sync_handler */",
    "        { 0x9fdf4ULL, 0x140ULL },    /* el0_svc_common */",
    "        { 0xf41b0ULL, 0x84ULL },     /* __arm64_sys_getpid */",
    "        { 0x2c00ULL, 0x180ULL },     /* el0_sync */",
    "        { 0x9fdd4ULL, 0x20ULL },     /* do_el0_svc */",
    "    };",
    "",
])
s = s[:start] + new + s[end:]

# replace the voting loop with interval intersection
vote_start = s.find("    uintptr_t best = 0;")
assert vote_start > 0
vote_end = s.find("    pr_info(\"kaslr ring:", vote_start)
assert vote_end > vote_start

vote = nl.join([
    "    uintptr_t best = 0;",
    "    int32_t best_votes = 0;",
    "    /* For each sample IP and each candidate range, the slides that could put",
    "     * that IP inside that function form an interval; because the KASLR slide is",
    "     * 2 MiB aligned only a few aligned values qualify, so the true slide wins",
    "     * the vote. */",
    "    for (size_t c = 0; c < std::size(kCandidates); c++) {",
    "        for (size_t i = 0; i < nseen; i++) {",
    "            const uintptr_t delta = seen[i] - ::ghostlock::target::address::kImageTextBase;",
    "            const int64_t lo = static_cast<int64_t>(delta) -",
    "                               static_cast<int64_t>(kCandidates[c].off +",
    "                                                    kCandidates[c].size - 1);",
    "            const int64_t hi = static_cast<int64_t>(delta) -",
    "                               static_cast<int64_t>(kCandidates[c].off);",
    "            for (int64_t cand = (lo < 0 ? 0 : lo) & ~static_cast<int64_t>(0x1FFFFF);",
    "                 cand <= hi; cand += 0x200000) {",
    "                if (cand < 0) continue;",
    "                int32_t votes = 0;",
    "                for (size_t j = 0; j < nseen; j++) {",
    "                    const int64_t off_j =",
    "                            static_cast<int64_t>(seen[j] -",
    "                                                 ::ghostlock::target::address::kImageTextBase) -",
    "                            cand;",
    "                    if (off_j >= 0 &&",
    "                        static_cast<uintptr_t>(off_j) >= kCandidates[c].off &&",
    "                        static_cast<uintptr_t>(off_j) <",
    "                                kCandidates[c].off + kCandidates[c].size)",
    "                        votes++;",
    "                }",
    "                if (votes > best_votes) {",
    "                    best_votes = votes;",
    "                    best = static_cast<uintptr_t>(cand);",
    "                }",
    "            }",
    "        }",
    "    }",
    "",
])
s = s[:vote_start] + vote + s[vote_end:]
open(p, 'w', encoding='utf-8', newline='').write(s)
print("interval-intersection voting installed")
