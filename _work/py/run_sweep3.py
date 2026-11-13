import hashlib, subprocess, sys

local = r"ghostlock-app\build\native\ghostlock"
h = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]

CANDIDATES = [
    "36f6aa8",   # holder -> kobj_sysfs_ops   (sysfs read/write path)
    "30581e8",   # bpf_map_seq_info -> bpf_map_seq_ops
    "3056498",   # bpf_map_types -> cpu_map_ops
    "30565c0",   # bpf_prog_types -> cg_sockopt_prog_ops
    "30568b8",   # bpf_verifier_ops -> cg_sockopt_verifier_ops
    "30d9ac8",   # functions_type -> functions_ops
    "3ad8420",   # extensions_type -> extensions_group_ops
    "3ad8470",   # extensions_name_type -> extensions_value_group_ops
    "3ad84b8",   # extension_details_type -> extension_details_item_ops
    "3c3fa60",   # ipc_mdev_driver -> ipc_mdev_pm_ops
    "3c41150",   # chip_usb_misc_ctrl_driver -> pm_ops
    "3c77e58",   # iomcu_platdev -> iomcu_pm_ops
    "3c78590",   # igs_platdev -> igs_pm_ops
    "32608e0",   # laser_subdev_ops -> laser_subdev_core_ops
    "305bf98",   # shmem_aops (table start; safety reference)
]
sweep = ",".join(CANDIDATES)

def sh(cmd, timeout=600):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

subprocess.run(["adb", "push", local, "/data/local/tmp/glkU"], capture_output=True)
script = r"""
cd /data/local/tmp
chmod 755 glkU
echo "HASH $(sha256sum glkU | cut -c1-16) local %s"
echo "BOOT $(cat /proc/sys/kernel/random/boot_id) UP $(cut -d' ' -f1 /proc/uptime)"
GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_CLEAN_POISON=1 GLK_SWEEP_IDX=0 GLK_SWEEP=%s timeout 200 ./glkU --load-prebuilt-profile ./profile.bin > sweep3.log 2>&1
echo "rc=$? bytes=$(wc -c < sweep3.log)"
echo "setup=$(grep -c 'route setup' sweep3.log) done=$(grep -c 'route done' sweep3.log)"
grep -oE 'attempt=[0-9]+/[0-9]+' sweep3.log | tail -2
echo "BOOTAFTER $(cat /proc/sys/kernel/random/boot_id) UP $(cut -d' ' -f1 /proc/uptime)"
""" % (h, sweep)
r = sh(script)
print(r.stdout.strip() if r else "(shell dropped => a candidate faulted: the sweep hit)")
