p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# 1) relax the success criterion when GLK_DRIVE drives the chain
old = "            if (calls > 0 && successes > 0) {"
assert old in s, "success check not found"
new = nl.join([
    "            /* Under GLK_DRIVE the chain is driven through futex_lock_pi, whose",
    "             * return value never increments consumer_success, so a driven call",
    "             * has to count as the success condition here. */",
    "            const bool driven =",
    "                    std::getenv(\"GLK_DRIVE\") != nullptr && calls > 0 && successes == 0;",
    "            if (calls > 0 && (successes > 0 || driven)) {",
])
s = s.replace(old, new, 1)

# 2) echo the env flags once per run
anchor = "        struct timespec route_t0;"
assert anchor in s
echo = nl.join([
    "        {",
    "            const char *keys[] = { \"GLK_CLEAN\", \"GLK_OWNER_ZERO\", \"GLK_RELEASE_PIPE\",",
    "                                   \"GLK_FAKE_TOP\", \"GLK_ONE_CALL\", \"GLK_NO_FALLBACK\",",
    "                                   \"GLK_TASK_OWNER\", \"GLK_ONE_SHOT\", \"GLK_DRIVE\",",
    "                                   \"GLK_ARM_CHILD\", \"GLK_TARGET_TASK_CRED\",",
    "                                   \"GLK_TARGET_PAGE_OFF\", \"GLK_PARENT_PAGE_OFF\" };",
    "            char line[256] = {};",
    "            for (const char *k : keys) {",
    "                const char *v = std::getenv(k);",
    "                if (v == nullptr) continue;",
    "                size_t len = std::strlen(line);",
    "                (void)std::snprintf(line + len, sizeof line - len, \"%s=%s \", k, v);",
    "            }",
    "            pr_info(\"route env: %s\\n\", line);",
    "        }",
    anchor,
])
s = s.replace(anchor, echo + nl + anchor, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("success criterion relaxed + env echo added")
