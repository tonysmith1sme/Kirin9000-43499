p = r'E:\Kirin9000-43499\work\nop-an00-exploit\src\kernelsnitch\utils.h'
s = open(p, encoding='utf-8').read()

helper = '''
/* Panic-safe logging: the exploit can take the kernel down mid-route, and a
 * plain printf() dies with the process (page cache only).  Flush + fsync on
 * every line so the last line before a panic is still on disk. */
static inline void pr_sync(void) {
    fflush(stdout);
    fsync(STDOUT_FILENO);
}
'''
anchor = '#define COLOR_GREEN "\\033[32m"'
assert anchor in s
s = s.replace(anchor, helper + '\n' + anchor, 1)

for color in ('COLOR_RED "[!] ', 'COLOR_RED "[-] ', 'COLOR_YELLOW "[*] ', 'COLOR_GREEN "[+] '):
    old = 'printf(%s%%s:%%d " COLOR_DEFAULT fmt, __FILE__, __LINE__, ##__VA_ARGS__); \\' % color
    new = 'printf(%s%%s:%%d " COLOR_DEFAULT fmt, __FILE__, __LINE__, ##__VA_ARGS__); \\\n        pr_sync(); \\' % color
    if old in s:
        s = s.replace(old, new)
        print('patched', color.split('"')[1][:4])
    else:
        print('MISS', color)

open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('utils.h logging made panic-safe')
