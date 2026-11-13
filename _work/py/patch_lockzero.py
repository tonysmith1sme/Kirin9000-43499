p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()

old = """            const uint64_t clean_lock =
                    std::getenv("GLK_CLEAN_POISON") != nullptr
                        ? clean_alias(0x03d2e808ULL)
                        : clean_alias(static_cast<uint64_t>(
                                              ::ghostlock::kernel::ASHMEM_MISC_FOPS_OFF) - 8ULL);"""
new = """            /* GLK_LOCK_ZERO forces the all-zero .bss window; the default aims at
             * the ashmem miscdevice fops slot (lock + 8 == the slot), which is
             * only usable if the .data word before the slot is zero at runtime
             * (that word is rt_mutex.wait_lock and raw_spin_trylock() reads it). */
            const uint64_t clean_lock =
                    std::getenv("GLK_LOCK_ZERO") != nullptr
                        ? clean_alias(0x03d2e808ULL)
                        : clean_alias(static_cast<uint64_t>(
                                              ::ghostlock::kernel::ASHMEM_MISC_FOPS_OFF) - 8ULL);"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_LOCK_ZERO added; default lock = ashmem slot - 8")
