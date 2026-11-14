p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

old = "    auto *hdr = static_cast<struct perf_event_mmap_page *>(mapped);"
assert old in s
new = nl.join([
    old,
    "    int32_t n_ev = 0, n_sample = 0, n_other = 0, first_type = -1;",
])

old2 = "        if (ev->type == PERF_RECORD_SAMPLE) {"
assert old2 in s
new2 = nl.join([
    "        n_ev++;",
    "        if (first_type < 0) first_type = static_cast<int32_t>(ev->type);",
    "        if (ev->type == PERF_RECORD_SAMPLE) {",
    "            n_sample++;",
])
s = s.replace(old2, new2, 1)
s = s.replace("        } else {\n            n_other++;\n        }\n", "")
# count non-sample events
old3 = "        pos += ev->size;"
assert old3 in s
new3 = nl.join([
    "        pos += ev->size;",
    "    }",
    "    pr_info(\"kaslr ring: events=%d samples=%d first_type=%d head=%llu tail=%llu\\n\",",
    "            n_ev, n_sample, first_type,",
    "            static_cast<unsigned long long>(head),",
    "            static_cast<unsigned long long>(hdr->data_tail));",
    "    {",
])
s = s.replace(old3, new3, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("ring diagnostics added")
