p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "        pr_info(\"[p1] witness owner task=0x%016zx\\n\", static_cast<size_t>(self_task));" + nl + "        for (;;) pause();"
assert old in s, "witness tail not found"

new = nl.join([
    "        pr_info(\"[p1] witness owner task=0x%016zx\\n\", static_cast<size_t>(self_task));",
    "        /* GLK_WITNESS_REPORT: after the chain has had time to swap this task's",
    "         * cred pointer, report the uid this thread now runs with.  The write",
    "         * targets the witness task, so the child process's uid says nothing. */",
    "        if (std::getenv(\"GLK_WITNESS_REPORT\") != nullptr) {",
    "            for (int32_t i = 0; i < 400; i++) usleep(1000);",
    "            pr_info(\"witness uid=%d euid=%d gid=%d\\n\", ::getuid(), ::geteuid(), ::getgid());",
    "            if (::getuid() == 0) pr_info(\"witness CRED SWAP OK\\n\");",
    "        }",
    "        for (;;) pause();",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("witness reporting added")
