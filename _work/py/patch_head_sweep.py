p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

start = s.find("            const uint64_t clean_lock =")
assert start > 0, "clean_lock start not found"
end = s.find("- 8ULL);", start)
assert end > start, "clean_lock end not found"
end += len("- 8ULL);")
old_block = s[start:end]

new_block = nl.join([
    "            /* GLK_SWEEP=<hex,...>: one lock-window candidate (an image offset)",
    "             * per route invocation, wrapping around.  With a benign R a",
    "             * surviving run means the chain walked our node, executed the",
    "             * store and then took the !rt_mutex_owner() early return, i.e.",
    "             * the candidate has runtime-zero wait_lock/rb_leftmost/owner --",
    "             * that is the success criterion now that the trigger is fixed. */",
    "            uint64_t sweep_off = 0;",
    "            if (const char *sw = std::getenv(\"GLK_SWEEP\"); sw != nullptr) {",
    "                int32_t count = 1;",
    "                for (const char *q2 = sw; *q2 != 0; q2++) {",
    "                    if (*q2 == ',') {",
    "                        count++;",
    "                    }",
    "                }",
    "                int32_t want = 0;",
    "                if (const char *ai = std::getenv(\"GLK_SWEEP_IDX\"); ai != nullptr) {",
    "                    want = static_cast<int32_t>(std::atoi(ai)) % count;",
    "                }",
    "                int32_t idx = 0;",
    "                for (const char *cur = sw; *cur != 0;) {",
    "                    char *end2 = nullptr;",
    "                    const uint64_t v = static_cast<uint64_t>(",
    "                            std::strtoull(cur, &end2, 16));",
    "                    if (idx == want) {",
    "                        sweep_off = v;",
    "                        break;",
    "                    }",
    "                    idx++;",
    "                    if (end2 == cur) {",
    "                        break;",
    "                    }",
    "                    cur = (*end2 == ',') ? end2 + 1 : end2;",
    "                }",
    "            }",
    old_block,
    "            const uint64_t clean_lock_final =",
    "                    sweep_off != 0 ? clean_alias(sweep_off - 8ULL) : clean_lock;",
]) + nl

s = s[:start] + new_block + s[end:]
s = s.replace("{9, clean ? clean_lock", "{9, clean ? clean_lock_final", 1)

anchor = "        calls = calls_total;" + nl + "        successes = successes_total;"
assert anchor in s, "tail anchor missing"
bump = nl.join([
    anchor,
    "        if (std::getenv(\"GLK_SWEEP_IDX\") != nullptr) {",
    "            const int32_t done = static_cast<int32_t>(",
    "                    std::atoi(std::getenv(\"GLK_SWEEP_IDX\")));",
    "            char next[16];",
    "            (void) snprintf(next, sizeof(next), \"%d\", done + 1);",
    "            (void) setenv(\"GLK_SWEEP_IDX\", next, 1);",
    "        }",
])
s = s.replace(anchor, bump, 1)

open(p, 'w', encoding='utf-8', newline='').write(s)
print("sweep re-added on the HEAD-based route")
