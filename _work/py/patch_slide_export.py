p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# expose the slide probe to other translation units
anchor = "namespace ghostlock::route"
i = s.find(anchor)
assert i > 0
shim = nl.join([
    "namespace ghostlock::support",
    "{",
    "/* Cached slide for callers that build payloads before the route runs. */",
    "uintptr_t kaslr_slide_once()",
    "{",
    "    static const uintptr_t s = perf_kaslr_slide_probe();",
    "    return s;",
    "}",
    "}",
    "",
])
s = s[:i] + shim + s[i:]
open(p, 'w', encoding='utf-8', newline='').write(s)

# declare it
p2 = r"ghostlock-app\src\core\support\decls.hpp"
s2 = open(p2, encoding='utf-8', newline='').read()
nl2 = "\r\n" if "\r\n" in s2 else "\n"
old = "void dump_payload_windows(const char *tag);"
assert old in s2
if "kaslr_slide_once" not in s2:
    s2 = s2.replace(old, old + nl2 + "uintptr_t kaslr_slide_once(void);", 1)
    open(p2, 'w', encoding='utf-8', newline='').write(s2)
print("slide exposed to support")
