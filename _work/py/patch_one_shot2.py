p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# 1) drop the misplaced guard
start = s.find("            /* GLK_ONE_SHOT performs exactly one pselect/requeue per process.")
if start > 0:
    end = s.find("            const bool arm_child", start)
    s = s[:start] + s[end:]

# 2) force one attempt when GLK_ONE_SHOT is set
old = "        const int32_t attempts = layout.compact_waiter.value_or(0) ? 4 : 1;"
assert old in s
new = nl.join([
    "        /* Each attempt leaves the forged node inside the *real* lock's waiter",
    "         * tree, so the next attempt trips rt_mutex_top_waiter()'s BUG_ON",
    "         * (rtmutex_common.h:64) or walks a stale child pointer in",
    "         * rt_mutex_enqueue().  GLK_ONE_SHOT keeps a run to a single",
    "         * attempt, which is all a working primitive needs. */",
    "        const int32_t attempts =",
    "                std::getenv(\"GLK_ONE_SHOT\") != nullptr",
    "                    ? 1",
    "                    : (layout.compact_waiter.value_or(0) ? 4 : 1);",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_ONE_SHOT now caps attempts at 1")
