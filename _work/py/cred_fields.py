"""Find cred-field offsets from the disassembly instead of guessing.

Two witnesses:
  * __arm64_sys_getuid       loads cred->uid and cred->user_ns
  * selinux_cred_free       loads cred->security
  * security_cred_free      LSM wrapper, same field
Prints the instruction window so the offsets can be read off directly."""
import json
import os
import subprocess
import sys

OUT = r"_work\dev\kernel_image.elf"
ODOMP = r"_work\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-objdump.exe"
KALL = r"_work\out\kallsyms.json"
BASE = 0xFFFFFFC010000000

doc = json.load(open(KALL))
syms = doc["syms"]
table = {n: (v[0] if isinstance(v, list) else v) for n, v in syms.items()}
IMG_BASE = doc["relative_base"]
print("relative_base %#x  text %#x  count %d"
      % (IMG_BASE, table.get("_text", 0), doc["count"]))

WANT = ["__arm64_sys_getuid", "from_kuid_munged", "selinux_cred_free",
        "security_cred_free", "__put_cred", "put_cred_rcu", "commit_creds",
        "prepare_creds", "cred_init", "selinux_cred_alloc_blank"]
found = {}
for w in WANT:
    for n, a in table.items():
        if n == w:
            found[w] = a
            break
print("symbols:")
for w in WANT:
    print("  %-26s %s" % (w, hex(found[w]) if w in found else "MISSING"))


def dis(name, nbytes=0x60):
    if name not in found:
        return
    off = found[name] - IMG_BASE
    va = BASE + off
    print("\n=== %s @ image %#x ===" % (name, off))
    r = subprocess.run([ODOMP, "-d", "--triple=aarch64", "--no-show-raw-insn",
                        "--start-address=%#x" % va,
                        "--stop-address=%#x" % (va + nbytes), OUT],
                       capture_output=True, text=True)
    print(r.stdout.strip()[-3000:])
    if r.returncode != 0:
        print("rc", r.returncode, r.stderr[-300:])


for n in sys.argv[1:] or ["__arm64_sys_getuid", "selinux_cred_free", "security_cred_free"]:
    dis(n)
