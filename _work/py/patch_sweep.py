p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()

# sweep: one candidate image-offset per attempt, taken from GLK_SWEEP
old = """            const uint64_t clean_lock =
                    std::getenv("GLK_LOCK_ZERO") != nullptr
                        ? clean_alias(0x03d2e808ULL)
                        : clean_alias(static_cast<uint64_t>(
                                              ::ghostlock::kernel::ASHMEM_MISC_FOPS_OFF) - 8ULL);"""
new = """            /* GLK_SWEEP=<hex,hex,...>: one candidate .data image offset per
             * attempt.  Combined with GLK_CLEAN_POISON this is a landing sweep:
             * a fault means raw_spin_trylock(lock->wait_lock) succeeded and the
             * erase really ran on our node for that candidate, i.e. the slot is
             * a usable write anchor ([T-8]/[T+8]/[T+0x10] are zero at runtime). */
            uint64_t sweep_off = 0;
            if (const char *sw = std::getenv("GLK_SWEEP"); sw != nullptr) {
                int32_t want = 0;
                if (const char *ai = std::getenv("GLK_SWEEP_IDX"); ai != nullptr) {
                    want = static_cast<int32_t>(std::atoi(ai));
                }
                int32_t idx = 0;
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
                }
            }
            const uint64_t clean_lock =
                    sweep_off != 0 ? clean_alias(sweep_off - 8ULL)
                    : std::getenv("GLK_LOCK_ZERO") != nullptr
                        ? clean_alias(0x03d2e808ULL)
                        : clean_alias(static_cast<uint64_t>(
                                              ::ghostlock::kernel::ASHMEM_MISC_FOPS_OFF) - 8ULL);"""
assert old in s, "lock block not found"
s = s.replace(old, new, 1)

# publish the attempt index for the sweep parser
old2 = """            pr_info("pselect pre-select attempt=%d/%d compact=%d +%.0fms\\n","""
new2 = """            {
                char idxbuf[16];
                (void) snprintf(idxbuf, sizeof(idxbuf), "%d", attempt - 1);
                (void) setenv("GLK_SWEEP_IDX", idxbuf, 1);
            }
            pr_info("pselect pre-select attempt=%d/%d compact=%d +%.0fms\\n","""
assert old2 in s, "pre-select anchor not found"
s = s.replace(old2, new2, 1)

open(p, 'w', encoding='utf-8', newline='').write(s)
print("sweep mode added")
