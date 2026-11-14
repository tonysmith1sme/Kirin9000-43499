p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = nl.join([
    "            const uint64_t child_target =",
    "                    std::getenv(\"GLK_TARGET_RAW\") != nullptr",
    "                        ? env_off(\"GLK_TARGET_RAW\", 0xdead000000002000ULL)",
    "                        : clean_alias(env_off(\"GLK_TARGET_OFF\", 0x03b97708ULL));",
])
assert old in s, "child_target block not found"

new = nl.join([
    "            /* Three ways to name the target.  The direct-map alias is only",
    "             * valid for pages whose physical offset equals the image offset -",
    "             * it faults for ordinary .data (netdev_max_backlog, pid_max),",
    "             * which is what the earlier failed runs were really hitting.",
    "             * GLK_TARGET_IMAGE anchors on the runtime address of init_task",
    "             * (profile::init_task(), which carries the slide) and steps to the",
    "             * requested image offset from there. */",
    "            const uint64_t child_target =",
    "                    std::getenv(\"GLK_TARGET_RAW\") != nullptr",
    "                        ? env_off(\"GLK_TARGET_RAW\", 0xdead000000002000ULL)",
    "                    : std::getenv(\"GLK_TARGET_IMAGE\") != nullptr",
    "                        ? static_cast<uint64_t>(::ghostlock::profile::init_task()) +",
    "                                  (env_off(\"GLK_TARGET_OFF\", 0x03b97708ULL) -",
    "                                   static_cast<uint64_t>(::ghostlock::profile::init_task() -",
    "                                                         ::ghostlock::target::address::",
    "                                                                 kImageTextBase))",
    "                        : clean_alias(env_off(\"GLK_TARGET_OFF\", 0x03b97708ULL));",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_TARGET_IMAGE added")
