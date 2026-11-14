p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# insert an early guard in the route's execute body
anchor = "            const bool arm_child = std::getenv(\"GLK_ARM_CHILD\") != nullptr;"
assert anchor in s
guard = nl.join([
    "            /* GLK_ONE_SHOT performs exactly one pselect/requeue per process.",
    "             * The forged node and the lock window live in the payload page,",
    "             * and the kernel leaves its own nodes behind in that tree, so a",
    "             * second attempt starts from a polluted rb-tree and trips either",
    "             * rt_mutex_top_waiter()'s BUG_ON or a garbage child pointer in",
    "             * rt_mutex_enqueue()'s walk.  One shot per run keeps the tree",
    "             * pristine. */",
    "            if (std::getenv(\"GLK_ONE_SHOT\") != nullptr) {",
    "                static bool fired = false;",
    "                if (fired) {",
    "                    return execute_result::success();",
    "                }",
    "                fired = true;",
    "            }",
    anchor,
])
s = s.replace(anchor, guard, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_ONE_SHOT added")
