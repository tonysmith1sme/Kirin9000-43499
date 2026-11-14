p = r"ghostlock-app\src\core\support\util.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"

start = s.find("    void remember_payload_user(unsigned char *p) {")
assert start > 0
end = s.find("    unsigned char *skb_buf() {", start)
assert end > start
block = s[start:end]
s = s[:start] + s[end:]

# reinsert inside ghostlock::support
marker = "namespace ghostlock::support {"
i = s.find(marker)
assert i > 0
insert_at = s.find(nl, i) + 1
s = s[:insert_at] + nl + block.rstrip(nl) + nl + s[insert_at:]
open(p, 'w', encoding='utf-8', newline='').write(s)
print("helpers moved into ghostlock::support")
