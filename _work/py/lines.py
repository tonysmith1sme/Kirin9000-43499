import sys
p, a, b = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with open(p, encoding='utf-8', errors='replace') as f:
    for i, line in enumerate(f, 1):
        if a <= i <= b:
            sys.stdout.write("%5d %s" % (i, line))
