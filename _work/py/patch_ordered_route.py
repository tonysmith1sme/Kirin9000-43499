p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "            race->consumer_go.store(0);"
assert old in s
new = nl.join([
    "            /* GLK_ORDERED: every pselect pass has now stamped the stale waiter,",
    "             * so release the consumer for exactly this sequence and give the",
    "             * chain a moment to run against the stamped frame. */",
    "            if (std::getenv(\"GLK_ORDERED\") != nullptr) {",
    "                race->consumer_fire.store(attempt);",
    "                for (int32_t spin = 0; spin < 300; spin++) {",
    "                    if (race->consumer_success.load() > 0) break;",
    "                    usleep(1000);",
    "                }",
    "            }",
    "            race->consumer_go.store(0);",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("ordered release added to the route")
