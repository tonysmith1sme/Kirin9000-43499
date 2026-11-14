p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

start = s.find("namespace ghostlock::support" + nl + "{" + nl + "/* Cached slide")
assert start > 0, "shim not found"
end = s.find("} /* namespace */", start)
end2 = s.find(nl + "}", end)
# the shim ends with a closing brace for its own namespace
shim_end = s.find(nl + "}" + nl + nl, start)
assert shim_end > start
shim = s[start:shim_end + len(nl + "}" + nl + nl)]
s = s[:start] + s[shim_end + len(nl + "}" + nl + nl):]

# reinsert after the anonymous namespace that defines the probe
marker = "} /* namespace */"
i = s.find(marker)
assert i > 0
insert_at = s.find(nl, i) + 1
s = s[:insert_at] + nl + shim.rstrip(nl) + nl + s[insert_at:]
open(p, 'w', encoding='utf-8', newline='').write(s)
print("shim relocated after the probe")
