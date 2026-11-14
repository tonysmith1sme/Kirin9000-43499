p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

start = s.find("namespace {" + nl + nl + "/* Runtime KASLR slide from perf sample IPs.")
assert start > 0, "helper block not found"
end = s.find("} /* namespace */", start)
assert end > start
end = s.find(nl, end) + 1
block = s[start:end]
s = s[:start] + s[end:]

# reinsert after the last #include line
lines = s.split(nl)
last_inc = max(i for i, l in enumerate(lines) if l.startswith("#include"))
lines[last_inc + 1:last_inc + 1] = ["", block.rstrip(nl)]
s = nl.join(lines)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("helper relocated after the includes")
