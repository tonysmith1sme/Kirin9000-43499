p = r"ghostlock-app\src\core\race\threads.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "                    calls_this_seq++;"
assert old in s
new = nl.join([
    "                    calls_this_seq++;",
    "                    /* GLK_ONE_CALL keeps the consumer to a single PI-chain",
    "                     * drive per sequence: extra calls land outside the",
    "                     * pselect window, where the stamped stack frame no longer",
    "                     * exists, and those are the runs that die in the chain",
    "                     * tail. */",
    "                    if (std::getenv(\"GLK_ONE_CALL\") != nullptr) {",
    "                        race->consumer_go.store(0);",
    "                        break;",
    "                    }",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_ONE_CALL added")
