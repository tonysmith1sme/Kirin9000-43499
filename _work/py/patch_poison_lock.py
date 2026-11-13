p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()

old = """            const uint64_t clean_lock =
                    clean_alias(static_cast<uint64_t>(
                                        ::ghostlock::kernel::ASHMEM_MISC_FOPS_OFF) - 8ULL);"""
new = """            /* With GLK_CLEAN_POISON the lock must be the all-zero .bss window:
             * the ashmem slot's preceding word is not zero at runtime, so
             * raw_spin_trylock(&lock->wait_lock) would fail and the chain would
             * spin in its retry loop without ever reaching rt_mutex_dequeue(). */
            const uint64_t clean_lock =
                    std::getenv("GLK_CLEAN_POISON") != nullptr
                        ? clean_alias(0x03d2e808ULL)
                        : clean_alias(static_cast<uint64_t>(
                                              ::ghostlock::kernel::ASHMEM_MISC_FOPS_OFF) - 8ULL);"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("poison uses the zero-window lock")
