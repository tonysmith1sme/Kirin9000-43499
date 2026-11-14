p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# include the generated table
if "kallsyms_text_offsets.h" not in s:
    anchor = '#include "support/sigreturn_stamp.h"'
    assert anchor in s
    s = s.replace(anchor, anchor + nl + '#include "route/kallsyms_text_offsets.h"', 1)

# replace the voting block
start = s.find("    uintptr_t best = 0;")
assert start > 0
end = s.find("    pr_info(\"kaslr ring:", start)
assert end > start

vote = nl.join([
    "    uintptr_t best = 0;",
    "    int32_t best_votes = 0;",
    "    /* A sampled IP only becomes a slide when a real function start is",
    "     * subtracted from it, so scan the embedded text-symbol table: the true",
    "     * slide is the aligned value that recurs across samples. */",
    "    constexpr uintptr_t kAlign = 0x200000ULL;",
    "    uintptr_t cands[512] = {};",
    "    int32_t counts[512] = {};",
    "    size_t nc = 0;",
    "    for (size_t i = 0; i < nseen; i++) {",
    "        const uintptr_t delta = seen[i] - ::ghostlock::target::address::kImageTextBase;",
    "        for (uint32_t f = 0; f < detail::kTextOffsetCount; f++) {",
    "            const uintptr_t off = detail::kTextOffsets[f];",
    "            if (delta <= off) continue;",
    "            const uintptr_t cand = delta - off;",
    "            if ((cand & (kAlign - 1)) != 0) continue;",
    "            size_t k = 0;",
    "            for (; k < nc; k++) {",
    "                if (cands[k] == cand) break;",
    "            }",
    "            if (k == nc) {",
    "                if (nc >= std::size(cands)) continue;",
    "                cands[nc] = cand;",
    "                counts[nc] = 0;",
    "                nc++;",
    "            }",
    "            counts[k]++;",
    "            if (counts[k] > best_votes) {",
    "                best_votes = counts[k];",
    "                best = cand;",
    "            }",
    "        }",
    "    }",
    "    pr_info(\"kaslr vote: candidates=%zu best=%d\\n\", nc, best_votes);",
    "",
])
s = s[:start] + vote + s[end:]

# namespace for detail: my helper lives in an anonymous namespace; qualify with the real one
s = s.replace("detail::kTextOffsetCount", "::ghostlock::route::detail::kTextOffsetCount")
s = s.replace("detail::kTextOffsets[f]", "::ghostlock::route::detail::kTextOffsets[f]")
open(p, 'w', encoding='utf-8', newline='').write(s)
print("symbol-table voting installed")
