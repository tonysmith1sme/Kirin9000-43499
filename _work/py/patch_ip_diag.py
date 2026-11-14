p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# 1) declarations
old = "    int32_t n_ev = 0, n_sample = 0, first_type = -1;"
assert old in s
s = s.replace(old, old + nl + "    uint64_t first_ip_raw = 0, first_ip_tag = 0;", 1)

# 2) capture the first sample IP
old2 = "            if (ip >= 0xffffffc000000000ULL && ip < 0xffffffd000000000ULL && nseen < 128)"
assert old2 in s
s = s.replace(old2, nl.join([
    "            if (n_sample == 1) {",
    "                first_ip_raw = ip & ~(0xfULL << 56);",
    "                first_ip_tag = ip;",
    "            }",
    old2,
]), 1)

# 3) extend the probe log
old3 = '    pr_info("kaslr probe: votes=%d best=%#zx\\n", best_votes, best);'
assert old3 in s, "probe log line not found"
s = s.replace(old3, nl.join([
    '    pr_info("kaslr probe: votes=%d best=%#zx raw=%#llx tagged=%#llx\\n",',
    '            best_votes, best, static_cast<unsigned long long>(first_ip_raw),',
    '            static_cast<unsigned long long>(first_ip_tag));',
]), 1)

open(p, 'w', encoding='utf-8', newline='').write(s)
print("first-IP diagnostics added")
