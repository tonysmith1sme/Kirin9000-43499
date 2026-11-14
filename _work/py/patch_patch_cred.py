p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

anchor = "    void dump_payload_windows(const char *tag) {"
assert anchor in s

func = nl.join([
    "    /* Patch the page-resident fake cred with the runtime image addresses that",
    "     * init_cred only has after boot: user_ns and group_info come from",
    "     * init_user_ns/init_groups, whose addresses need the KASLR slide, and",
    "     * security points at a zeroed page area (sid 0).  Called by the route, which",
    "     * is where the slide is computed. */",
    "    void patch_fake_cred(uintptr_t slide, unsigned long sec_off)",
    "    {",
    "        if (g_payload_user == nullptr) return;",
    "        const size_t co = ghostlock::kernel::CRED_COPY_OFF;",
    "        const uint64_t base_img =",
    "                static_cast<uint64_t>(::ghostlock::target::address::kImageTextBase);",
    "        const uint64_t runtime = base_img + static_cast<uint64_t>(slide);",
    "        auto wr = [&](size_t off, uint64_t v) {",
    "            __builtin_memcpy(g_payload_user + co + off, &v, sizeof v);",
    "        };",
    "        /* layout with CONFIG_KEYS: 4 key pointers, then security, user, user_ns,",
    "         * group_info; without it everything shifts down by 0x20. */",
    "        const size_t kKeys = (sec_off >= 0x68) ? 0x20 : 0;",
    "        (void) kKeys;",
    "        wr(sec_off, runtime + 0x0ULL); /* placeholder, overwritten below */",
    "        wr(sec_off, 0);",
    "        wr(sec_off + 0x08, 0);                        /* user */",
    "        wr(sec_off + 0x10, runtime + 0x3703510ULL);   /* user_ns  = &init_user_ns */",
    "        wr(sec_off + 0x18, runtime + 0x3704978ULL);   /* group_info = &init_groups */",
    "        pr_info(\"cred patched: sec=%#lx user_ns=%#llx groups=%#llx\\n\", sec_off,",
    "                static_cast<unsigned long long>(runtime + 0x3703510ULL),",
    "                static_cast<unsigned long long>(runtime + 0x3704978ULL));",
    "    }",
    "",
    anchor,
])
s = s.replace(anchor, func, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("patch_fake_cred added")
