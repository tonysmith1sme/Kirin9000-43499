import sys
p = sys.argv[1]
s = open(p, encoding='utf-8', errors='replace').read()
a = s.find(sys.argv[2])
b = s.find(sys.argv[3], a)
lo = max(0, a - int(sys.argv[4]))
hi = b + int(sys.argv[5])
sys.stdout.buffer.write(s[lo:hi].encode('utf-8', 'replace'))
