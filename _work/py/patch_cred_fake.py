p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

anchor = "            const bool force_cred_copy ="
assert anchor in s, "force_cred_copy not found"

add = nl.join([
    "            /* GLK_CRED_FAKE writes the exact layout observed in this image's",
    "             * init_cred (usage=4 at 0x00, all uid/gid zero, cap_permitted/",
    "             * effective/bset = 0x1ffffffffff at 0x30/0x38/0x40), which is what",
    "             * getuid() and the capability checks read. */",
    "            if (std::getenv(\"GLK_CRED_FAKE\") != nullptr) {",
    "                const size_t co = tcp_layout ? kernel::TCP_CRED_COPY_OFF",
    "                                             : kernel::CRED_COPY_OFF;",
    "                for (size_t i = 0; i < 0x100; i++) p[co + i] = 0;",
    "                put32(p, co + 0x00, 4);                     /* usage */",
    "                put64(p, co + 0x30, 0x1ffffffffffULL);      /* cap_permitted */",
    "                put64(p, co + 0x38, 0x1ffffffffffULL);      /* cap_effective */",
    "                put64(p, co + 0x40, 0x1ffffffffffULL);      /* cap_bset */",
    "                pr_info(\"cred fake written at %#zx\\n\", co);",
    "            }",
    anchor,
])
s = s.replace(anchor, add, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("GLK_CRED_FAKE added")
