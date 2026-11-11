import subprocess
import sys

src = open(r'E:\Kirin9000-43499\_work\py\gen_bin.py', encoding='utf-8').read()
src = src.replace('("enter_delay_us", 50000)',
                  '("enter_delay_us", 3000000)')
src = src.replace("OUT = sys.argv[1]",
                  "OUT = r'E:\\Kirin9000-43499\\work\\ghostlock-profile\\pslow.bin'")
src = src.replace('SHIFT = int(sys.argv[2])', 'SHIFT = -2')
src = src.replace('COMPACT = int(sys.argv[3])', 'COMPACT = 1')
path = r'E:\Kirin9000-43499\_work\py\_slow.py'
open(path, 'w', encoding='utf-8', newline='\n').write(src)
r = subprocess.run([sys.executable, path], capture_output=True, text=True)
print(r.stdout.strip() or r.stderr.strip()[-300:])
