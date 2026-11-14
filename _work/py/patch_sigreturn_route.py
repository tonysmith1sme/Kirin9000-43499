p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# include
old_inc = '#include "core/support/util.h"'
if old_inc not in s:
    # find any core/support include to anchor on
    import re
    m = re.search(r'#include "core/support/[^"]+"', s)
    assert m, "no support include found"
    old_inc = m.group(0)
if "sigreturn_stamp.h" not in s:
    s = s.replace(old_inc, old_inc + nl + '#include "core/support/sigreturn_stamp.h"', 1)

# insert the stamping step before the pselect pre-select log
anchor = '            pr_info("pselect pre-select attempt=%d/%d compact=%d +%.0fms\\n",'
assert anchor in s, "pre-select log not found"

new = nl.join([
    "            /* GLK_SIGRETURN stamps the stale waiter through rt_sigreturn's",
    "             * fpsimd copy instead of (or before) the fd_set window.  The kernel",
    "             * copies 0x210 bytes of user_fpsimd_state into a stack local, so the",
    "             * payload no longer depends on fd_set geometry - but the offset",
    "             * between that local and the victim frame still has to be found, so",
    "             * GLK_SIGRETURN_POISON fills every word with a poison first: a fault",
    "             * inside raw_spin_trylock()/the chain proves the copy reaches the",
    "             * waiter at all. */",
    "            if (std::getenv(\"GLK_SIGRETURN\") != nullptr) {",
    "                static bool armed = false;",
    "                if (!armed) armed = support::sigreturn_stamp_arm();",
    "                uint64_t stamp_words[64] = {};",
    "                if (std::getenv(\"GLK_SIGRETURN_POISON\") != nullptr) {",
    "                    for (size_t i = 0; i < 64; i++) stamp_words[i] = 0xdead0000dead0000ULL;",
    "                } else {",
    "                    for (size_t i = 0; i < std::size(words) && i < 64; i++)",
    "                        stamp_words[i] = words[i].value;",
    "                }",
    "                const char *stamp_err = nullptr;",
    "                const int32_t stamp_rc =",
    "                        support::sigreturn_stamp(stamp_words, 64, &stamp_err);",
    "                pr_info(\"sigreturn stamp rc=%d err=%s\\n\", stamp_rc,",
    "                        stamp_err != nullptr ? stamp_err : \"ok\");",
    "            }",
    anchor,
])
s = s.replace(anchor, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("sigreturn step wired into the route")
