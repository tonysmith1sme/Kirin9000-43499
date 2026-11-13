p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()

old = """                int32_t idx = 0;
                const char *cur = sw;
                while (*cur != 0) {
                    char *end = nullptr;
                    const uint64_t v = static_cast<uint64_t>(std::strtoull(cur, &end, 16));
                    if (idx == want) {
                        sweep_off = v;
                        break;
                    }
                    idx++;
                    if (end == cur) {
                        break;
                    }
                    cur = (*end == ',') ? end + 1 : end;
                }"""
new = """                /* Wrap around so a single-entry list repeats for every attempt
                 * (the device dies after ~7 spray rounds, so a sweep must fit in
                 * one window or be pinned to one candidate). */
                int32_t count = 1;
                for (const char *q2 = sw; *q2 != 0; q2++) {
                    if (*q2 == ',') {
                        count++;
                    }
                }
                const int32_t pick = (count > 0) ? (want % count) : 0;
                int32_t idx = 0;
                const char *cur = sw;
                while (*cur != 0) {
                    char *end = nullptr;
                    const uint64_t v = static_cast<uint64_t>(std::strtoull(cur, &end, 16));
                    if (idx == pick) {
                        sweep_off = v;
                        break;
                    }
                    idx++;
                    if (end == cur) {
                        break;
                    }
                    cur = (*end == ',') ? end + 1 : end;
                }"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("sweep wraps around")
