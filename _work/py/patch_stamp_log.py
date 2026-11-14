p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

anchor = nl.join([
    "            for (size_t i = 0; i < std::size(words); i++) {",
    "                struct pselect_waiter_word *w = &words[i];",
])
assert anchor in s

log = nl.join([
    "            pr_info(\"stamp: pc=%016llx right=%016llx left=%016llx task=%016llx \"",
    "                    \"lock=%016llx prio=%d mode=%s%s%s\\n\",",
    "                    (unsigned long long) words[0].value,",
    "                    (unsigned long long) words[1].value,",
    "                    (unsigned long long) words[2].value,",
    "                    (unsigned long long) words[6].value,",
    "                    (unsigned long long) getenv(\"GLK_NO_LOCK\") ? 0ULL : words[7].value,",
    "                    139,",
    "                    arm_child ? \"arm\" : \"clean\",",
    "                    arm_child ? \"+arm\" : \"\",",
    "                    std::getenv(\"GLK_ONE_SHOT\") ? \"+one\" : \"\");",
    anchor,
])
s = s.replace(anchor, log, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("stamp dump log added")
