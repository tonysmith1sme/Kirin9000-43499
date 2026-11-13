import sys, io

def show(path, pat, before=0, after=60):
    s = open(path, encoding='utf-8', errors='replace').read()
    i = s.find(pat)
    if i < 0:
        print("NOT FOUND:", pat)
        return
    print(s[max(0, i-before):i+after])
    print("=" * 60)

if __name__ == '__main__':
    show(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 0,
         int(sys.argv[4]) if len(sys.argv) > 4 else 60)
