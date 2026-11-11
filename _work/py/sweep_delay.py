import subprocess
import sys

BASE = r'E:\Kirin9000-43499\work\ghostlock-profile\pb_%d.bin'
ADB = r'D:\Android\Sdk\platform-tools\adb.exe'

# regenerate the profile generator into a parameterised copy first
src = open(r'E:\Kirin9000-43499\_work\py\gen_bin.py', encoding='utf-8').read()

for delay in (10000, 30000, 100000, 150000):
    body = src.replace('("enter_delay_us", 50000)', '("enter_delay_us", %d)' % delay)
    body = body.replace(r"OUT = sys.argv[1]", r"OUT = r'%s'" % (BASE % delay))
    body = body.replace('SHIFT = int(sys.argv[2])', 'SHIFT = 4')
    body = body.replace('COMPACT = int(sys.argv[3])', 'COMPACT = 1')
    path = r'E:\Kirin9000-43499\_work\py\_sweep_%d.py' % delay
    open(path, 'w', encoding='utf-8', newline='\n').write(body)
    r = subprocess.run([sys.executable, path], capture_output=True, text=True)
    print(r.stdout.strip() or r.stderr.strip()[-200:])
    subprocess.run([ADB, 'push', BASE % delay,
                    '/data/local/tmp/gl/pb_%d.bin' % delay], capture_output=True)
print('profiles pushed')
