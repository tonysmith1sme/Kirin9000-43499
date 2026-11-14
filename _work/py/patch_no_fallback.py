p = r"ghostlock-app\src\core\race\threads.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "                    if (sched_ret != 0) {"
assert old in s, "fallback block not found"

new = nl.join([
    "                    /* GLK_NO_FALLBACK drops the futex_lock_pi fallback: that path",
    "                     * starts a second, independent PI chain against the real",
    "                     * lock, which is what still reaches wake_up_process() and",
    "                     * faults once the stamped frame is in place.  One chain per",
    "                     * run, on our own lock, is what the shapes assume. */",
    "                    if (sched_ret != 0 &&",
    "                        std::getenv(\"GLK_NO_FALLBACK\") == nullptr) {",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_NO_FALLBACK added")
