p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

# remove the shim entirely
start = s.find("namespace ghostlock::support")
if start > 0:
    end = s.find("kaslr_slide_once()", start)
    if end > 0:
        close = s.find("}" + nl + "}" + nl, end)
        if close > 0:
            s = s[:start] + s[close + len("}" + nl + "}" + nl):]
open(p, 'w', encoding='utf-8', newline='').write(s)
print("shim removed")
