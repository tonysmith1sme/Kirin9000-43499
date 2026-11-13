p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()

old = """            {
                char idxbuf[16];
                (void) snprintf(idxbuf, sizeof(idxbuf), "%d", attempt - 1);
                (void) setenv("GLK_SWEEP_IDX", idxbuf, 1);
            }
"""
new = """            /* The W2 retry loop invokes this route once per attempt and every
             * invocation has attempt == 1, so the sweep index lives in the
             * environment instead of a new mutable global: read it here, bump it
             * at the end of execute(). */
"""
assert old in s
s = s.replace(old, new, 1)

old2 = """        calls = calls_total;
        successes = successes_total;
        return status;"""
new2 = """        calls = calls_total;
        successes = successes_total;
        if (std::getenv("GLK_SWEEP_IDX") != nullptr) {
            const int32_t done = static_cast<int32_t>(
                    std::atoi(std::getenv("GLK_SWEEP_IDX")));
            char next[16];
            (void) snprintf(next, sizeof(next), "%d", done + 1);
            (void) setenv("GLK_SWEEP_IDX", next, 1);
        }
        return status;"""
assert old2 in s
s = s.replace(old2, new2, 1)

open(p, 'w', encoding='utf-8', newline='').write(s)
print("sweep counter moved into the environment")
