p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old_line = "std::getenv(\"GLK_OWNER_ZERO\") != nullptr ? 0ULL : waiter_task);"
assert old_line in s, "owner write not found"

new = nl.join([
    "std::getenv(\"GLK_OWNER_ZERO\") != nullptr",
    "                                  ? 0ULL",
    "                              : std::getenv(\"GLK_OWNER_INIT\") != nullptr",
    "                                  ? static_cast<uint64_t>(0xffffff80036f4980ULL)",
    "                                  : waiter_task);",
])
s = s.replace(old_line, new, 1)

# document why
s = s.replace("/* GLK_OWNER_ZERO drives the !rt_mutex_owner() branch: the chain",
              "/* GLK_OWNER_INIT points lock->owner at init_task: [9] then takes the\n"
              " * non-zero-owner path instead of waking rt_mutex_top_waiter(lock)->task,\n"
              " * so [10]-[12] run on init_task's (empty) pi_waiters and\n"
              " * task_blocked_on_lock(init_task) == NULL terminates the chain.\n"
              " * GLK_OWNER_ZERO drives the !rt_mutex_owner() branch: the chain", 1)

open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_OWNER_INIT added")
