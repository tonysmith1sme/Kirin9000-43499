p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "            if (write_layout.needs_credential_copy &&"
assert old in s, "credential copy guard not found"
if "force_cred_copy" not in s:
    new = nl.join([
        "            /* GLK_TARGET_TASK_CRED needs the page-resident fake cred even when",
        "             * the stock write layout would not have asked for it. */",
        "            const bool force_cred_copy =",
        "                    std::getenv(\"GLK_TARGET_TASK_CRED\") != nullptr;",
        "            if ((write_layout.needs_credential_copy || force_cred_copy) &&",
    ])
    s = s.replace(old, new, 1)
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print("cred copy forced")
else:
    print("already forced")
