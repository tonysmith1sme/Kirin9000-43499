p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# remember the user pointer and expose a post-run dump
old = "    unsigned char *skb_buf() {"
assert old in s
new = nl.join([
    "    namespace {",
    "    /* Verification helper: the payload page's userspace base, so the route can",
    "     * read the same bytes back after the chain ran (the page is still alive",
    "     * inside the run, and its kernel alias is what the chain wrote through). */",
    "    unsigned char *g_payload_user = nullptr;",
    "    }",
    "",
    "    void remember_payload_user(unsigned char *p) { g_payload_user = p; }",
    "",
    "    void dump_payload_windows(const char *tag) {",
    "        if (g_payload_user == nullptr) return;",
    "        auto rd = [](const unsigned char *p, size_t off) {",
    "            uint64_t v = 0;",
    "            __builtin_memcpy(&v, p + off, sizeof v);",
    "            return v;",
    "        };",
    "        pr_info(\"%s e40=%016llx e50=%016llx e58=%016llx e60=%016llx e68=%016llx \"",
    "                \"e70=%016llx e78=%016llx f00=%016llx\\n\",",
    "                tag,",
    "                (unsigned long long) rd(g_payload_user, 0xE40),",
    "                (unsigned long long) rd(g_payload_user, 0xE50),",
    "                (unsigned long long) rd(g_payload_user, 0xE58),",
    "                (unsigned long long) rd(g_payload_user, 0xE60),",
    "                (unsigned long long) rd(g_payload_user, 0xE68),",
    "                (unsigned long long) rd(g_payload_user, 0xE70),",
    "                (unsigned long long) rd(g_payload_user, 0xE78),",
    "                (unsigned long long) rd(g_payload_user, 0xF00));",
    "    }",
    "",
    old,
])
s = s.replace(old, new, 1)

# record the pointer when the payload is built
old2 = "        unsigned char *p = skb_buf() + chunk + chunk_bias;"
assert old2 in s
s = s.replace(old2, old2 + nl + "        remember_payload_user(p);", 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("payload verification helpers added")
